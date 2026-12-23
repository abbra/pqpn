package li.vda.pqpn

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import uniffi.pqpn_android.InvitePreview
import uniffi.pqpn_android.JoinScopeInfo

/**
 * Two-step approval: the invitation's own (unauthenticated) identity, then the routing
 * scope the gateway signs after proving that identity. Enrollment receives exactly the
 * scope the user saw; the engine refuses it if the gateway states a different one.
 */
internal class InviteApproval(
    private val preview: (String) -> InvitePreview,
    private val fetchScope: (String) -> JoinScopeInfo,
    private val join: (String, JoinScopeInfo) -> Unit,
    private val background: (() -> Unit) -> Unit = { it() },
    private val onError: (Throwable) -> Unit = {},
) {
    data class Pending(
        val uri: String,
        val details: InvitePreview,
        val scope: JoinScopeInfo? = null,
        val loading: Boolean = false,
    )

    var pending by mutableStateOf<Pending?>(null)
        private set

    fun review(uri: String) {
        pending = null
        val trimmed = uri.trim()
        pending = Pending(trimmed, preview(trimmed))
    }

    fun decline() {
        pending = null
    }

    fun approve() {
        val current = pending ?: return
        if (current.loading) return
        val scope = current.scope
        if (scope != null) {
            pending = null
            join(current.uri, scope)
            return
        }
        val loading = current.copy(loading = true)
        pending = loading
        background {
            runCatching { fetchScope(current.uri) }
                .onSuccess { fetched ->
                    // Ignore the answer if the user declined or replaced the invitation meanwhile.
                    if (pending === loading) pending = current.copy(scope = fetched)
                }
                .onFailure {
                    if (pending === loading) pending = null
                    onError(it)
                }
        }
    }
}
