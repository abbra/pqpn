package li.vda.pqpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import uniffi.pqpn_android.ScreenshareAttachMode
import uniffi.pqpn_android.ScreenshareAttachRequest
import uniffi.pqpn_android.ScreenshareClipboardPolicy
import uniffi.pqpn_android.ScreenshareFileTransferPolicy
import uniffi.pqpn_android.ScreenshareFleetSeal
import uniffi.pqpn_android.ScreenshareRdpTransport
import uniffi.pqpn_android.ScreenshareStartRequest
import uniffi.pqpn_android.ScreenshareTofuPolicy
import uniffi.pqpn_android.ScreenshareTrust
import uniffi.pqpn_android.ScreenshareTrustOutcome
import uniffi.pqpn_android.ScreenshareViewerInfo

class ScreenshareControllerTest {
    private class InMemoryTrustStore(initial: ScreenshareTrustConfig = ScreenshareTrustConfig()) : ScreenshareTrustStore {
        private val configs = mutableMapOf("c1" to initial)

        override fun load(connectionId: String): ScreenshareTrustConfig =
            configs[connectionId] ?: ScreenshareTrustConfig()

        override fun saveMode(connectionId: String, mode: ScreenshareTrustModePref) {
            configs[connectionId] = load(connectionId).copy(mode = mode)
        }

        override fun upsertFleetSeal(connectionId: String, seal: ScreenshareFleetSeal) {
            val cur = load(connectionId)
            configs[connectionId] = cur.copy(fleetSeals = cur.fleetSeals.filterNot { it.name == seal.name } + seal)
        }

        override fun removeFleetSeal(connectionId: String, name: String) {
            val cur = load(connectionId)
            configs[connectionId] = cur.copy(fleetSeals = cur.fleetSeals.filterNot { it.name == name })
        }

        override fun recordPin(connectionId: String, hostName: String, hostPeerId: String, nowMs: Long) {
            val cur = load(connectionId)
            val updated = cur.pinnedHosts.filterNot { it.hostName.equals(hostName, ignoreCase = true) } +
                PinnedScreenshareHost(hostName, hostPeerId, nowMs)
            configs[connectionId] = cur.copy(pinnedHosts = updated)
        }

        override fun removePin(connectionId: String, hostName: String) {
            val cur = load(connectionId)
            configs[connectionId] = cur.copy(pinnedHosts = cur.pinnedHosts.filterNot { it.hostName.equals(hostName, ignoreCase = true) })
        }

        override fun removeConnection(connectionId: String) {
            configs.remove(connectionId)
        }
    }

    private val hostPeer = "ab".repeat(32)
    private val seal = ScreenshareFleetSeal("corp", "42".repeat(16), "11".repeat(32))

    private fun viewerInfo(outcome: ScreenshareTrustOutcome) = ScreenshareViewerInfo(
        sessionId = "ss-1",
        hostPeerId = hostPeer,
        hostName = "client2",
        profile = "gnome",
        rdpTransport = ScreenshareRdpTransport.PlainInE2e,
        width = 1280u,
        height = 720u,
        viewOnly = false,
        clipboard = ScreenshareClipboardPolicy.BIDIRECTIONAL,
        fileTransfer = ScreenshareFileTransferPolicy.DISABLED,
        audio = true,
        trustOutcome = outcome,
    )

    @Test
    fun unpinnedTofuRequiresApprovalAndBindsToShownPeerId() {
        val store = InMemoryTrustStore(ScreenshareTrustConfig(ScreenshareTrustModePref.TOFU))
        val started = mutableListOf<ScreenshareStartRequest>()
        val connected = mutableListOf<ScreenshareViewerInfo>()
        val controller = ScreenshareController(
            store = store,
            startViewer = { req, cb ->
                started += req
                cb(Result.success(viewerInfo(ScreenshareTrustOutcome.Pinned)))
            },
            attachViewer = { _, _ -> error("unexpected attach") },
            onConnected = { connected += it },
        )

        controller.request("c1", ScreenshareAction.Start("client2", hostPeer, "gnome", viewOnly = false))
        assertTrue(started.isEmpty())
        assertNotNull(controller.pendingTofu)

        controller.approveTofu()
        assertEquals(1, started.size)
        // Must bind to RequirePinned(hostPeer) rather than PinNew to prevent gateway swap.
        assertEquals(
            ScreenshareTrust.Tofu(ScreenshareTofuPolicy.RequirePinned(hostPeer)),
            started.single().trust,
        )
        assertEquals(hostPeer, store.load("c1").pinnedPeerIdFor("client2"))
        assertEquals(1, connected.size)
        assertNull(controller.pendingTofu)
        assertFalse(controller.connecting)
    }

    @Test
    fun decliningTofuNeverConnectsOrPins() {
        val store = InMemoryTrustStore(ScreenshareTrustConfig(ScreenshareTrustModePref.TOFU))
        val started = mutableListOf<ScreenshareStartRequest>()
        val controller = ScreenshareController(
            store = store,
            startViewer = { req, _ -> started += req },
            attachViewer = { _, _ -> error("unexpected attach") },
        )

        controller.request("c1", ScreenshareAction.Start("client2", hostPeer, "gnome", viewOnly = true))
        assertNotNull(controller.pendingTofu)
        controller.declineTofu()
        assertNull(controller.pendingTofu)
        assertTrue(started.isEmpty())
        assertNull(store.load("c1").pinnedPeerIdFor("client2"))
    }

    @Test
    fun fleetSealFallbackPromptsTofuOnlyWhenHostIsUnattested() {
        val store = InMemoryTrustStore(
            ScreenshareTrustConfig(ScreenshareTrustModePref.KUIPA_SEAL_OR_TOFU, fleetSeals = listOf(seal)),
        )
        val started = mutableListOf<ScreenshareStartRequest>()
        var failWith = "screenshare: host `client2` did not present a trusted kuipa fleet seal attestation (host_trust = kuipa-seal)"
        val controller = ScreenshareController(
            store = store,
            startViewer = { req, cb ->
                started += req
                cb(Result.failure(RuntimeException(failWith)))
            },
            attachViewer = { _, _ -> error("unexpected attach") },
        )

        // Unattested host under KuipaSealOrTofu prompts TOFU after KuipaSeal probe.
        controller.request("c1", ScreenshareAction.Start("client2", hostPeer, "gnome", viewOnly = false))
        assertEquals(1, started.size)
        assertEquals(ScreenshareTrust.KuipaSeal(listOf(seal)), started.single().trust)
        assertNotNull(controller.pendingTofu)
        assertNull(controller.error)

        // Tampered fleet seal signature must fail closed without prompting TOFU.
        controller.declineTofu()
        failWith = "screenshare: fleet attestation signature verification failed"
        controller.request("c1", ScreenshareAction.Start("client2", hostPeer, "gnome", viewOnly = false))
        assertNull(controller.pendingTofu)
        assertNotNull(controller.error)
        assertTrue(controller.error!!.contains("not valid"))
    }

    @Test
    fun shadowAttachPassesShadowModeThrough() {
        val store = InMemoryTrustStore(
            ScreenshareTrustConfig(
                ScreenshareTrustModePref.TOFU,
                pinnedHosts = listOf(PinnedScreenshareHost("client2", hostPeer, 1L)),
            ),
        )
        val attached = mutableListOf<ScreenshareAttachRequest>()
        val controller = ScreenshareController(
            store = store,
            startViewer = { _, _ -> error("unexpected start") },
            attachViewer = { req, cb ->
                attached += req
                cb(Result.success(viewerInfo(ScreenshareTrustOutcome.Pinned)))
            },
        )

        controller.request(
            "c1",
            ScreenshareAction.Attach("ss-9", "client2", hostPeer, "gnome", ScreenshareAttachMode.Shadow),
        )
        assertEquals(1, attached.size)
        assertEquals("ss-9", attached.single().sessionId)
        assertEquals(ScreenshareAttachMode.Shadow, attached.single().mode)
    }

    @Test
    fun malformedHostPeerIdFailsClosedWithoutPromptingOrConnecting() {
        val store = InMemoryTrustStore(ScreenshareTrustConfig(ScreenshareTrustModePref.TOFU))
        val started = mutableListOf<ScreenshareStartRequest>()
        val controller = ScreenshareController(
            store = store,
            startViewer = { req, _ -> started += req },
            attachViewer = { _, _ -> error("unexpected attach") },
        )

        controller.request("c1", ScreenshareAction.Start("client2", "not-a-peer-id", "gnome", viewOnly = false))
        assertNull(controller.pendingTofu)
        assertTrue(started.isEmpty())
        assertNotNull(controller.error)
        assertTrue(controller.error!!.contains("malformed"))
    }

    @Test
    fun resetDiscardsStaleInFlightCallbacks() {
        val store = InMemoryTrustStore(
            ScreenshareTrustConfig(
                ScreenshareTrustModePref.TOFU,
                pinnedHosts = listOf(PinnedScreenshareHost("client2", hostPeer, 1L)),
            ),
        )
        var pendingCb: ((Result<ScreenshareViewerInfo>) -> Unit)? = null
        val connected = mutableListOf<ScreenshareViewerInfo>()
        val controller = ScreenshareController(
            store = store,
            startViewer = { _, cb -> pendingCb = cb },
            attachViewer = { _, _ -> error("unexpected attach") },
            onConnected = { connected += it },
        )

        controller.request("c1", ScreenshareAction.Start("client2", hostPeer, "gnome", viewOnly = false))
        assertTrue(controller.connecting)
        controller.reset()
        assertFalse(controller.connecting)

        // Late callback from the cancelled request must be ignored.
        pendingCb!!(Result.success(viewerInfo(ScreenshareTrustOutcome.PinnedNew("ff".repeat(32)))))
        assertTrue(connected.isEmpty())
        assertEquals(hostPeer, store.load("c1").pinnedPeerIdFor("client2"))
    }
}
