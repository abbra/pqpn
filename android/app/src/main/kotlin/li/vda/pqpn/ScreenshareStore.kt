package li.vda.pqpn

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import uniffi.pqpn_android.ScreenshareFleetSeal

/** Per-connection host identity verification mode for `pqpn screenshare`. */
enum class ScreenshareTrustModePref(
    val wireId: String,
    val label: String,
    val description: String,
) {
    KUIPA_SEAL_OR_TOFU(
        "kuipa_seal_or_tofu",
        "Fleet seal or TOFU",
        "Trust hosts proving a configured kuipa fleet seal automatically; confirm and pin unattested hosts on first connect.",
    ),
    KUIPA_SEAL(
        "kuipa_seal",
        "Fleet seal only",
        "Strict enterprise mode: require a trusted shared kuipa fleet seal and reject unattested hosts.",
    ),
    TOFU(
        "tofu",
        "TOFU only",
        "Verify hosts only by pinned ML-DSA peer IDs; confirm new hosts before pinning.",
    );

    companion object {
        fun fromWire(raw: String?): ScreenshareTrustModePref {
            val trimmed = raw?.trim().orEmpty()
            return entries.firstOrNull {
                it.wireId.equals(trimmed, ignoreCase = true) || it.name.equals(trimmed, ignoreCase = true)
            } ?: KUIPA_SEAL_OR_TOFU
        }
    }
}

/** A previously pinned screenshare host identity under TOFU for one gateway connection. */
data class PinnedScreenshareHost(
    val hostName: String,
    val hostPeerId: String,
    val pinnedAtMs: Long,
)

/** Per-connection screenshare host-trust settings. */
data class ScreenshareTrustConfig(
    val mode: ScreenshareTrustModePref = ScreenshareTrustModePref.KUIPA_SEAL_OR_TOFU,
    val fleetSeals: List<ScreenshareFleetSeal> = emptyList(),
    val pinnedHosts: List<PinnedScreenshareHost> = emptyList(),
) {
    fun pinnedPeerIdFor(hostName: String): String? {
        val needle = hostName.trim()
        return pinnedHosts.firstOrNull { it.hostName.equals(needle, ignoreCase = true) }?.hostPeerId
    }
}

/** Validate and canonicalize a 64-hex ML-DSA `PeerId`. */
internal fun normalizePeerId(raw: String): String? {
    val compact = raw.trim().lowercase()
    if (compact.length != 64 || !compact.all { it in '0'..'9' || it in 'a'..'f' }) return null
    return compact
}

/** Validate and canonicalize a 32-hex `kuipa` `SealId` (dashes and whitespace ignored). */
internal fun normalizeSealId(raw: String): String? {
    val compact = raw.trim().replace("-", "").lowercase()
    if (compact.length != 32 || !compact.all { it in '0'..'9' || it in 'a'..'f' }) return null
    return compact
}

/** Validate standard base64 matching Rust's `base64::engine::general_purpose::STANDARD`. */
private fun isStandardBase64(s: String): Boolean {
    if (s.length < 16 || s.length % 4 != 0) return false
    val padStart = s.indexOf('=')
    val bodyEnd = if (padStart == -1) s.length else padStart
    val padLen = s.length - bodyEnd
    if (padLen > 2) return false
    for (i in 0 until bodyEnd) {
        val c = s[i]
        val ok = c in 'A'..'Z' || c in 'a'..'z' || c in '0'..'9' || c == '+' || c == '/'
        if (!ok) return false
    }
    for (i in bodyEnd until s.length) {
        if (s[i] != '=') return false
    }
    return true
}

/** Validate a user-entered [`ScreenshareFleetSeal`], returning a clean seal or an error message. */
internal fun validateFleetSeal(
    name: String,
    sealId: String,
    pubkeyOrPeerId: String,
): Pair<ScreenshareFleetSeal?, String?> {
    val trimmedName = name.trim()
    if (trimmedName.isEmpty()) return null to "Enter a name for this fleet seal."
    val normalizedSeal = normalizeSealId(sealId)
        ?: return null to "Seal ID must be 32 hexadecimal characters."
    val compactKey = pubkeyOrPeerId.filterNot { it.isWhitespace() }
    if (compactKey.isEmpty()) return null to "Enter the fleet seal's 64-hex peer ID or base64 public key."
    val canonicalKey = normalizePeerId(compactKey) ?: if (isStandardBase64(compactKey)) {
        compactKey
    } else {
        return null to "Key must be a 64-hex peer ID or standard base64 ML-DSA public key."
    }
    return ScreenshareFleetSeal(trimmedName, normalizedSeal, canonicalKey) to null
}

internal fun trustConfigToJson(cfg: ScreenshareTrustConfig): String = JSONObject()
    .put("mode", cfg.mode.wireId)
    .put(
        "seals",
        JSONArray(
            cfg.fleetSeals.map { s ->
                JSONObject()
                    .put("name", s.name)
                    .put("sealId", s.sealId)
                    .put("key", s.pubkeyOrPeerId)
            },
        ),
    )
    .put(
        "pins",
        JSONArray(
            cfg.pinnedHosts.map { p ->
                JSONObject()
                    .put("hostName", p.hostName)
                    .put("hostPeerId", p.hostPeerId)
                    .put("pinnedAtMs", p.pinnedAtMs)
            },
        ),
    )
    .toString()

internal fun trustConfigFromJson(raw: String?): ScreenshareTrustConfig {
    if (raw.isNullOrBlank()) return ScreenshareTrustConfig()
    val obj = runCatching { JSONObject(raw) }.getOrNull() ?: return ScreenshareTrustConfig()
    val mode = ScreenshareTrustModePref.fromWire(obj.optString("mode"))
    val sealsArr = obj.optJSONArray("seals") ?: JSONArray()
    val sealsByName = LinkedHashMap<String, ScreenshareFleetSeal>()
    for (i in 0 until sealsArr.length()) {
        val s = sealsArr.optJSONObject(i) ?: continue
        val name = s.optString("name").trim()
        val sealId = normalizeSealId(s.optString("sealId")) ?: continue
        val key = s.optString("key").filterNot { it.isWhitespace() }
        if (name.isNotEmpty() && key.isNotEmpty()) {
            sealsByName[name.lowercase()] = ScreenshareFleetSeal(name, sealId, key)
        }
    }
    val pinsArr = obj.optJSONArray("pins") ?: JSONArray()
    val pinsByHost = LinkedHashMap<String, PinnedScreenshareHost>()
    for (i in 0 until pinsArr.length()) {
        val p = pinsArr.optJSONObject(i) ?: continue
        val hostName = p.optString("hostName").trim()
        val hostPeerId = normalizePeerId(p.optString("hostPeerId")) ?: continue
        if (hostName.isNotEmpty()) {
            pinsByHost[hostName.lowercase()] = PinnedScreenshareHost(hostName, hostPeerId, p.optLong("pinnedAtMs", 0L))
        }
    }
    return ScreenshareTrustConfig(mode, sealsByName.values.toList(), pinsByHost.values.toList())
}

/** Minimal store interface so [ScreenshareController] is unit-testable without Android Context. */
internal interface ScreenshareTrustStore {
    fun load(connectionId: String): ScreenshareTrustConfig
    fun saveMode(connectionId: String, mode: ScreenshareTrustModePref)
    fun upsertFleetSeal(connectionId: String, seal: ScreenshareFleetSeal)
    fun removeFleetSeal(connectionId: String, name: String)
    fun recordPin(connectionId: String, hostName: String, hostPeerId: String, nowMs: Long = System.currentTimeMillis())
    fun removePin(connectionId: String, hostName: String)
    fun removeConnection(connectionId: String)
}

/** Persistent per-connection screenshare trust store backed by SharedPreferences. */
class AndroidScreenshareTrustStore(private val context: Context) : ScreenshareTrustStore {
    private val prefs get() = context.getSharedPreferences("screenshare_trust", Context.MODE_PRIVATE)

    override fun load(connectionId: String): ScreenshareTrustConfig =
        trustConfigFromJson(prefs.getString(key(connectionId), null))

    override fun saveMode(connectionId: String, mode: ScreenshareTrustModePref) {
        save(connectionId, load(connectionId).copy(mode = mode))
    }

    override fun upsertFleetSeal(connectionId: String, seal: ScreenshareFleetSeal) {
        val current = load(connectionId)
        val updated = current.fleetSeals.filterNot { it.name.equals(seal.name, ignoreCase = true) } + seal
        save(connectionId, current.copy(fleetSeals = updated))
    }

    override fun removeFleetSeal(connectionId: String, name: String) {
        val current = load(connectionId)
        save(
            connectionId,
            current.copy(fleetSeals = current.fleetSeals.filterNot { it.name.equals(name.trim(), ignoreCase = true) }),
        )
    }

    override fun recordPin(connectionId: String, hostName: String, hostPeerId: String, nowMs: Long) {
        val normalizedHost = hostName.trim()
        val normalizedPeer = normalizePeerId(hostPeerId) ?: return
        if (normalizedHost.isEmpty()) return
        val current = load(connectionId)
        val updated = current.pinnedHosts.filterNot { it.hostName.equals(normalizedHost, ignoreCase = true) } +
            PinnedScreenshareHost(normalizedHost, normalizedPeer, nowMs)
        save(connectionId, current.copy(pinnedHosts = updated))
    }

    override fun removePin(connectionId: String, hostName: String) {
        val current = load(connectionId)
        save(
            connectionId,
            current.copy(pinnedHosts = current.pinnedHosts.filterNot { it.hostName.equals(hostName.trim(), ignoreCase = true) }),
        )
    }

    override fun removeConnection(connectionId: String) {
        prefs.edit().remove(key(connectionId)).apply()
    }

    private fun save(connectionId: String, config: ScreenshareTrustConfig) {
        prefs.edit().putString(key(connectionId), trustConfigToJson(config)).apply()
    }

    private fun key(connectionId: String) = "trust.$connectionId"
}
