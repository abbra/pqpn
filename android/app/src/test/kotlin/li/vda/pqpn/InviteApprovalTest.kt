package li.vda.pqpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test
import uniffi.pqpn_android.InvitePreview
import uniffi.pqpn_android.JoinScopeInfo

class InviteApprovalTest {
    private val details = InvitePreview("vpn.example:8444", "ab".repeat(32))
    private val scope = JoinScopeInfo(listOf("0.0.0.0/0"), listOf("10.0.0.1"), true)

    private fun approval(
        started: MutableList<Pair<String, JoinScopeInfo>>,
        fetch: (String) -> JoinScopeInfo = { scope },
        errors: MutableList<Throwable> = mutableListOf(),
    ) = InviteApproval({ uri -> if (uri == "bad") throw IllegalArgumentException("bad invite") else details },
        fetch, { uri, s -> started.add(uri to s) }, onError = { errors.add(it) })

    @Test
    fun decliningNeverStartsEnrollment() {
        val started = mutableListOf<Pair<String, JoinScopeInfo>>()
        val approval = approval(started)
        approval.review(" pqpn://join?test ")
        assertEquals(details, approval.pending?.details)
        approval.decline()
        approval.approve()
        assertNull(approval.pending)
        assertEquals(emptyList<Pair<String, JoinScopeInfo>>(), started)
    }

    @Test
    fun enrollmentNeedsTheIdentityAndThenTheScopeApproval() {
        val started = mutableListOf<Pair<String, JoinScopeInfo>>()
        val approval = approval(started)
        approval.review(" pqpn://join?first ")
        approval.approve()
        // The gateway's scope is shown; nothing is enrolled until it is approved too.
        assertEquals(scope, approval.pending?.scope)
        assertEquals(emptyList<Pair<String, JoinScopeInfo>>(), started)
        approval.approve()
        approval.approve()
        assertEquals(listOf("pqpn://join?first" to scope), started)
        assertNull(approval.pending)
    }

    @Test
    fun decliningTheScopeNeverEnrolls() {
        val started = mutableListOf<Pair<String, JoinScopeInfo>>()
        val approval = approval(started)
        approval.review("pqpn://join?first")
        approval.approve()
        approval.decline()
        approval.approve()
        assertEquals(emptyList<Pair<String, JoinScopeInfo>>(), started)
    }

    @Test
    fun aGatewayThatCannotProveItselfEndsTheReview() {
        val started = mutableListOf<Pair<String, JoinScopeInfo>>()
        val errors = mutableListOf<Throwable>()
        val approval = approval(started, { throw IllegalStateException("identity mismatch") }, errors)
        approval.review("pqpn://join?first")
        approval.approve()
        assertNull(approval.pending)
        assertEquals(1, errors.size)
        assertEquals(emptyList<Pair<String, JoinScopeInfo>>(), started)
    }

    @Test
    fun invalidReplacementCannotApproveAnEarlierInvitation() {
        val started = mutableListOf<Pair<String, JoinScopeInfo>>()
        val approval = approval(started)
        approval.review("first")
        assertThrows(IllegalArgumentException::class.java) { approval.review("bad") }
        approval.approve()
        assertNull(approval.pending)
        assertEquals(emptyList<Pair<String, JoinScopeInfo>>(), started)
    }
}
