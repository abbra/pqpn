package li.vda.pqpn

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import uniffi.pqpn_android.Gateway
import uniffi.pqpn_android.Profile
import java.security.KeyStore
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

enum class Ipv4ExitMode(val label: String) {
    GATEWAY("Follow gateway routes"),
    ON("Use IPv4 exit node"),
    OFF("Do not use IPv4 exit node"),
}

internal fun ipv4ExitRoutes(routes: List<String>, mode: Ipv4ExitMode): List<String> {
    fun isDefault(cidr: String): Boolean {
        val address = cidr.substringBefore('/')
        return '.' in address && ':' !in address && cidr.substringAfter('/', "") == "0"
    }
    return when (mode) {
        Ipv4ExitMode.GATEWAY -> routes
        Ipv4ExitMode.ON -> if (routes.any(::isDefault)) routes else routes + "0.0.0.0/0"
        Ipv4ExitMode.OFF -> routes.filterNot(::isDefault)
    }
}

enum class SplitMode(val label: String) {
    ALL("All apps"),
    ONLY("Only selected apps"),
    EXCEPT("All except selected apps"),
}

/** Which apps use the tunnel. A connection has several and one is active. */
data class SplitProfile(
    val id: String = UUID.randomUUID().toString(),
    val name: String,
    val mode: SplitMode = SplitMode.ALL,
    val packages: Set<String> = emptySet(),
)

/** A saved gateway. The secret half (identity, CA) lives in [ConnectionStore.profile]. */
data class Connection(
    val id: String,
    val name: String,
    val address: String,
    val splits: List<SplitProfile>,
    val activeSplit: String,
    /** Parallel data connections to the gateway; more can raise throughput at some battery cost. */
    val shards: Int = 1,
    val ipv4Exit: Ipv4ExitMode = Ipv4ExitMode.GATEWAY,
    /** This device's peer ID while an administrator still has to approve it, else null. */
    val unapprovedId: String? = null,
) {
    val split get() = splits.firstOrNull { it.id == activeSplit } ?: splits.first()
}

/**
 * Saved connections. Names and split profiles are plain preferences; each
 * connection's [Profile], with its secret ML-DSA identity, is encrypted at
 * rest with a non-exportable AES-GCM key from the Android Keystore. (The
 * Keystore has no ML-DSA, so it wraps the key bytes instead of holding them.)
 */
class ConnectionStore(private val context: Context) {
    private val prefs get() = context.getSharedPreferences("connections", Context.MODE_PRIVATE)

    fun list(): List<Connection> {
        val a = JSONArray(prefs.getString(KEY_ITEMS, "[]"))
        return (0 until a.length()).map { connFromJson(a.getJSONObject(it)) }
    }

    fun get(id: String) = list().firstOrNull { it.id == id }
    fun exists() = prefs.getString(KEY_ITEMS, "[]") != "[]"

    /** The connection the Quick Settings tile and a bare start use. */
    var lastUsed: String?
        get() = prefs.getString(KEY_LAST, null)
        set(v) = prefs.edit().putString(KEY_LAST, v).apply()

    fun add(profile: Profile, unapprovedId: String?): Connection {
        val conn = Connection(
            id = UUID.randomUUID().toString(),
            name = profile.gateways.firstOrNull()?.addr ?: "Gateway",
            address = profile.gateways.firstOrNull()?.addr.orEmpty(),
            splits = listOf(SplitProfile(name = "All apps")),
            activeSplit = "",
            unapprovedId = unapprovedId,
        ).let { it.copy(activeSplit = it.splits.first().id) }
        prefs.edit().putString(blobKey(conn.id), seal(profile)).apply()
        write(list() + conn)
        return conn
    }

    fun update(conn: Connection) = write(list().map { if (it.id == conn.id) conn else it })

    fun remove(id: String) {
        write(list().filter { it.id != id })
        prefs.edit().remove(blobKey(id)).apply()
        if (lastUsed == id) lastUsed = null
    }

    /** The sealed profile with the connection's own shard count. */
    fun profile(conn: Connection): Profile = profile(conn.id).copy(shards = conn.shards.toUByte())

    private fun profile(id: String): Profile {
        val raw = Base64.decode(prefs.getString(blobKey(id), null) ?: error("no profile for $id"), Base64.NO_WRAP)
        val cipher = Cipher.getInstance(TRANSFORM)
        cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, raw.copyOfRange(0, IV_LEN)))
        return profileFromJson(JSONObject(String(cipher.doFinal(raw, IV_LEN, raw.size - IV_LEN))))
    }

    private fun blobKey(id: String) = "blob.$id"

    private fun write(conns: List<Connection>) =
        prefs.edit().putString(KEY_ITEMS, JSONArray(conns.map(::connToJson)).toString()).apply()

    private fun seal(profile: Profile): String {
        val cipher = Cipher.getInstance(TRANSFORM)
        cipher.init(Cipher.ENCRYPT_MODE, key())
        val sealed = cipher.iv + cipher.doFinal(profileToJson(profile).toString().toByteArray())
        return Base64.encodeToString(sealed, Base64.NO_WRAP)
    }

    private fun key(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(ALIAS, null) as? SecretKey)?.let { return it }
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
            init(
                KeyGenParameterSpec.Builder(
                    ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
                )
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .build(),
            )
            generateKey()
        }
    }

    private fun connToJson(c: Connection) = JSONObject()
        .put("id", c.id).put("name", c.name).put("address", c.address).put("active", c.activeSplit).put("shards", c.shards)
        .put("ipv4Exit", c.ipv4Exit.name)
        .put("unapproved", c.unapprovedId) // null leaves it out
        .put(
            "splits",
            JSONArray(
                c.splits.map {
                    JSONObject().put("id", it.id).put("name", it.name).put("mode", it.mode.name)
                        .put("packages", JSONArray(it.packages.toList()))
                },
            ),
        )

    private fun connFromJson(j: JSONObject): Connection {
        val s = j.getJSONArray("splits")
        return Connection(
            id = j.getString("id"),
            name = j.getString("name"),
            address = j.getString("address"),
            splits = (0 until s.length()).map {
                val o = s.getJSONObject(it)
                val p = o.getJSONArray("packages")
                SplitProfile(
                    o.getString("id"),
                    o.getString("name"),
                    runCatching { SplitMode.valueOf(o.getString("mode")) }.getOrDefault(SplitMode.ALL),
                    (0 until p.length()).map(p::getString).toSet(),
                )
            },
            activeSplit = j.getString("active"),
            shards = j.optInt("shards", 1),
            ipv4Exit = runCatching { Ipv4ExitMode.valueOf(j.optString("ipv4Exit")) }.getOrDefault(Ipv4ExitMode.GATEWAY),
            unapprovedId = if (j.has("unapproved")) j.getString("unapproved") else null,
        )
    }

    private fun b64(b: ByteArray) = Base64.encodeToString(b, Base64.NO_WRAP)
    private fun unb64(s: String) = Base64.decode(s, Base64.NO_WRAP)

    private fun profileToJson(p: Profile) = JSONObject().apply {
        put("gateways", JSONArray(p.gateways.map { JSONObject().put("addr", it.addr).put("sni", it.sni) }))
        put("server_peer_id", p.serverPeerId)
        put("suite", p.suite.toInt())
        p.caPem?.let { put("ca_pem", b64(it)) }
        put("identity", b64(p.identity))
        put("shards", p.shards.toInt())
        put("probe", p.probeIntervalSecs.toLong())
        put("dead", p.deadAfterSecs.toLong())
        p.allowDefaultRoute?.let { put("allow_default_route", it) }
    }

    private fun profileFromJson(j: JSONObject): Profile {
        val gws = j.getJSONArray("gateways")
        return Profile(
            gateways = (0 until gws.length()).map {
                gws.getJSONObject(it).let { g -> Gateway(g.getString("addr"), g.getString("sni")) }
            },
            serverPeerId = j.getString("server_peer_id"),
            suite = j.getInt("suite").toUByte(),
            caPem = if (j.has("ca_pem")) unb64(j.getString("ca_pem")) else null,
            identity = unb64(j.getString("identity")),
            clientCertChain = emptyList(),
            shards = j.getInt("shards").toUByte(),
            probeIntervalSecs = j.getLong("probe").toUInt(),
            deadAfterSecs = j.getLong("dead").toUInt(),
            allowDefaultRoute = if (j.has("allow_default_route")) j.getBoolean("allow_default_route") else null,
        )
    }

    private companion object {
        const val ALIAS = "pqpn-profile"
        const val KEY_ITEMS = "items"
        const val KEY_LAST = "last"
        const val TRANSFORM = "AES/GCM/NoPadding"
        const val IV_LEN = 12
    }
}
