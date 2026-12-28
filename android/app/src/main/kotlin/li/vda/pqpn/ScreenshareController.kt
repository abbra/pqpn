package li.vda.pqpn

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import uniffi.pqpn_android.ScreenshareAttachMode
import uniffi.pqpn_android.ScreenshareAttachRequest
import uniffi.pqpn_android.ScreenshareStartRequest
import uniffi.pqpn_android.ScreenshareTofuPolicy
import uniffi.pqpn_android.ScreenshareTrust
import uniffi.pqpn_android.ScreenshareTrustOutcome
import uniffi.pqpn_android.ScreenshareViewerInfo

/** Action requested by the user for a remote graphical session. */
internal sealed interface ScreenshareAction {
    val hostName: String
    val hostPeerId: String
    val profile: String

    data class Start(
        override val hostName: String,
        override val hostPeerId: String,
        override val profile: String,
        val viewOnly: Boolean,
        val geometry: String? = null,
    ) : ScreenshareAction

    data class Attach(
        val sessionId: String,
        override val hostName: String,
        override val hostPeerId: String,
        override val profile: String,
        val mode: ScreenshareAttachMode,
    ) : ScreenshareAction
}

/** First-attempt trust plan derived from [ScreenshareTrustConfig] for a host. */
internal sealed interface InitialTrustPlan {
    /**
     * Connect immediately with [trust].
     *
     * When [promptTofuIfUnattested] is true, an explicit "did not present a trusted
     * kuipa fleet seal" rejection transitions into interactive TOFU confirmation,
     * whereas any tampered/mismatched attestation still fails closed.
     */
    data class ConnectNow(
        val trust: ScreenshareTrust,
        val promptTofuIfUnattested: Boolean,
    ) : InitialTrustPlan

    /** The host is unpinned and no fleet seals apply; ask the user before TOFU pinning. */
    data object PromptTofu : InitialTrustPlan
}

/** Compute the fail-closed initial trust plan for [hostName] under [config]. */
internal fun resolveInitialTrustPlan(
    config: ScreenshareTrustConfig,
    hostName: String,
): InitialTrustPlan {
    val pinned = config.pinnedPeerIdFor(hostName)
    return when (config.mode) {
        ScreenshareTrustModePref.KUIPA_SEAL ->
            InitialTrustPlan.ConnectNow(
                trust = ScreenshareTrust.KuipaSeal(config.fleetSeals),
                promptTofuIfUnattested = false,
            )

        ScreenshareTrustModePref.TOFU ->
            if (pinned != null) {
                InitialTrustPlan.ConnectNow(
                    trust = ScreenshareTrust.Tofu(ScreenshareTofuPolicy.RequirePinned(pinned)),
                    promptTofuIfUnattested = false,
                )
            } else {
                InitialTrustPlan.PromptTofu
            }

        ScreenshareTrustModePref.KUIPA_SEAL_OR_TOFU ->
            when {
                pinned != null -> InitialTrustPlan.ConnectNow(
                    trust = ScreenshareTrust.KuipaSealOrTofu(
                        fleetSeals = config.fleetSeals,
                        tofu = ScreenshareTofuPolicy.RequirePinned(pinned),
                    ),
                    promptTofuIfUnattested = false,
                )

                config.fleetSeals.isNotEmpty() -> InitialTrustPlan.ConnectNow(
                    // Probe fleet seal first without auto-pinning; fall back to
                    // interactive TOFU confirmation only if the host is unattested.
                    trust = ScreenshareTrust.KuipaSeal(config.fleetSeals),
                    promptTofuIfUnattested = true,
                )

                else -> InitialTrustPlan.PromptTofu
            }
    }
}

/**
 * True only when Rust rejected an unattested host under `KuipaSeal` mode
 * (never for tampered signatures, wrong seals, or mismatched keys).
 */
internal fun isUnattestedFleetSealError(message: String): Boolean =
    "did not present a trusted kuipa fleet seal attestation" in message.lowercase()

/**
 * Coordinates fail-closed host trust verification, interactive TOFU confirmation,
 * and connect/attach execution for Android screenshare sessions.
 */
internal class ScreenshareController(
    private val store: ScreenshareTrustStore,
    private val startViewer: (ScreenshareStartRequest, (Result<ScreenshareViewerInfo>) -> Unit) -> Unit,
    private val attachViewer: (ScreenshareAttachRequest, (Result<ScreenshareViewerInfo>) -> Unit) -> Unit,
    private val onConnected: (ScreenshareViewerInfo) -> Unit = {},
) {
    data class PendingTofu(
        val connectionId: String,
        val action: ScreenshareAction,
    )

    var pendingTofu by mutableStateOf<PendingTofu?>(null)
        private set

    var connecting by mutableStateOf(false)
        private set

    var error by mutableStateOf<String?>(null)
        private set

    private var generation = 0L

    fun clearError() {
        error = null
    }

    fun declineTofu() {
        pendingTofu = null
    }

    fun request(connectionId: String, action: ScreenshareAction) {
        if (connecting) return
        error = null
        pendingTofu = null
        val config = store.load(connectionId)
        when (val plan = resolveInitialTrustPlan(config, action.hostName)) {
            InitialTrustPlan.PromptTofu -> promptTofuOrFail(connectionId, action)

            is InitialTrustPlan.ConnectNow -> {
                execute(
                    connectionId = connectionId,
                    action = action,
                    trust = plan.trust,
                    promptTofuIfUnattested = plan.promptTofuIfUnattested,
                )
            }
        }
    }

    fun approveTofu() {
        val pending = pendingTofu ?: return
        if (connecting) return
        pendingTofu = null
        error = null
        // Fail closed: bind the inner E2E handshake to the exact 64-hex ML-DSA
        // peer ID shown in the confirmation dialog so a gateway cannot substitute
        // a different host between screenshare.list and screenshare.start/attach.
        val expectedPeer = normalizePeerId(pending.action.hostPeerId)
        if (expectedPeer == null) {
            error = "Host identity is missing or malformed; refusing TOFU pinning."
            return
        }
        execute(
            connectionId = pending.connectionId,
            action = pending.action,
            trust = ScreenshareTrust.Tofu(ScreenshareTofuPolicy.RequirePinned(expectedPeer)),
            promptTofuIfUnattested = false,
            persistPinOnSuccess = true,
        )
    }

    private fun promptTofuOrFail(connectionId: String, action: ScreenshareAction) {
        if (normalizePeerId(action.hostPeerId) == null) {
            error = "Host identity is missing or malformed; refusing TOFU pinning."
            return
        }
        pendingTofu = PendingTofu(connectionId, action)
    }

    fun reset() {
        generation++
        connecting = false
        pendingTofu = null
        error = null
    }

    private fun execute(
        connectionId: String,
        action: ScreenshareAction,
        trust: ScreenshareTrust,
        promptTofuIfUnattested: Boolean,
        persistPinOnSuccess: Boolean = false,
    ) {
        val gen = ++generation
        connecting = true
        val callback: (Result<ScreenshareViewerInfo>) -> Unit = { result ->
            if (gen == generation) {
                connecting = false
                result
                    .onSuccess { info ->
                        when (val outcome = info.trustOutcome) {
                            is ScreenshareTrustOutcome.PinnedNew ->
                                store.recordPin(connectionId, action.hostName, outcome.hostPeerId)

                            ScreenshareTrustOutcome.Pinned ->
                                if (persistPinOnSuccess) {
                                    store.recordPin(connectionId, action.hostName, info.hostPeerId)
                                }

                            is ScreenshareTrustOutcome.FleetSeal -> Unit
                        }
                        onConnected(info)
                    }
                    .onFailure { err ->
                        val msg = err.message ?: err.toString()
                        if (promptTofuIfUnattested && isUnattestedFleetSealError(msg)) {
                            promptTofuOrFail(connectionId, action)
                        } else {
                            error = failureText(err)
                        }
                    }
            }
        }

        when (action) {
            is ScreenshareAction.Start -> startViewer(
                ScreenshareStartRequest(
                    host = action.hostName,
                    profile = action.profile,
                    geometry = action.geometry,
                    dpi = null,
                    viewOnly = action.viewOnly,
                    trust = trust,
                ),
                callback,
            )

            is ScreenshareAction.Attach -> attachViewer(
                ScreenshareAttachRequest(
                    sessionId = action.sessionId,
                    mode = action.mode,
                    trust = trust,
                ),
                callback,
            )
        }
    }
}
