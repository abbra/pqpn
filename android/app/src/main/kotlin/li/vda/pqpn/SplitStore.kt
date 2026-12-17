package li.vda.pqpn

import android.content.Context

enum class SplitMode(val label: String) {
    ALL("All apps"),
    ONLY("Only selected apps"),
    EXCEPT("All except selected apps"),
}

/** Which apps use the tunnel. Read when the interface is built, so it applies on the next connect. */
class SplitStore(context: Context) {
    private val prefs = context.getSharedPreferences("split", Context.MODE_PRIVATE)

    var mode: SplitMode
        get() = prefs.getString("mode", null)?.let { runCatching { SplitMode.valueOf(it) }.getOrNull() } ?: SplitMode.ALL
        set(v) = prefs.edit().putString("mode", v.name).apply()

    var packages: Set<String>
        get() = prefs.getStringSet("packages", emptySet()).orEmpty()
        set(v) = prefs.edit().putStringSet("packages", v).apply()
}
