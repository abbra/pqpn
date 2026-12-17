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
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * The connection profile, including the secret ML-DSA identity, encrypted at
 * rest with a non-exportable AES-GCM key from the Android Keystore. (The
 * Keystore has no ML-DSA, so it wraps the key bytes instead of holding them.)
 */
class ProfileStore(private val context: Context) {
    private val prefs get() = context.getSharedPreferences("profile", Context.MODE_PRIVATE)

    fun load(): Profile? {
        val blob = prefs.getString(KEY_BLOB, null) ?: return null
        val raw = Base64.decode(blob, Base64.NO_WRAP)
        val cipher = Cipher.getInstance(TRANSFORM)
        cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, raw.copyOfRange(0, IV_LEN)))
        return fromJson(JSONObject(String(cipher.doFinal(raw, IV_LEN, raw.size - IV_LEN))))
    }

    fun exists() = prefs.contains(KEY_BLOB)

    fun save(profile: Profile) {
        val cipher = Cipher.getInstance(TRANSFORM)
        cipher.init(Cipher.ENCRYPT_MODE, key())
        val sealed = cipher.iv + cipher.doFinal(toJson(profile).toString().toByteArray())
        prefs.edit().putString(KEY_BLOB, Base64.encodeToString(sealed, Base64.NO_WRAP)).apply()
    }

    fun clear() = prefs.edit().clear().apply()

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

    private fun b64(b: ByteArray) = Base64.encodeToString(b, Base64.NO_WRAP)
    private fun unb64(s: String) = Base64.decode(s, Base64.NO_WRAP)

    private fun toJson(p: Profile) = JSONObject().apply {
        put("gateways", JSONArray(p.gateways.map { JSONObject().put("addr", it.addr).put("sni", it.sni) }))
        put("server_peer_id", p.serverPeerId)
        put("suite", p.suite.toInt())
        p.caPem?.let { put("ca_pem", b64(it)) }
        put("identity", b64(p.identity))
        put("shards", p.shards.toInt())
        put("probe", p.probeIntervalSecs.toLong())
        put("dead", p.deadAfterSecs.toLong())
    }

    private fun fromJson(j: JSONObject): Profile {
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
        )
    }

    private companion object {
        const val ALIAS = "pqpn-profile"
        const val KEY_BLOB = "blob"
        const val TRANSFORM = "AES/GCM/NoPadding"
        const val IV_LEN = 12
    }
}
