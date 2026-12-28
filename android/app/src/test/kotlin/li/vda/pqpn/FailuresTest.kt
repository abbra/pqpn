package li.vda.pqpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class FailuresTest {
    @Test
    fun engineErrorsBecomeAdvice() {
        for ((error, advice) in listOf(
            "connect: transport protocol error: invite is invalid, expired or already used" to "already used",
            "connect: protocol error: gateway identity does not match the pinned peer ID: the gateway is af3e" to "not the gateway you expected",
            "connect: http/2 error: stream error received: stream no longer needed" to "may not be authorized",
            "connect: io error: Connection refused (os error 111)" to "not accepting connections",
            "connect: timed out" to "did not answer",
            "invalid profile: invalid invite: missing token" to "not a complete PQPN invite",
            "screenshare: HOST IDENTITY CHANGED for `client2`" to "identity changed since it was pinned",
            "screenshare: host `client2` did not present a trusted kuipa fleet seal attestation" to "did not prove a trusted kuipa fleet seal",
            "screenshare: fleet attestation signature verification failed" to "not valid",
        )) {
            assertTrue(error, failureAdvice(error)!!.contains(advice))
        }
    }

    @Test
    fun onlyARefusalCanMeanWaitingForApproval() {
        assertTrue(isRefusal("connect: http/2 error: stream error received: stream no longer needed"))
        assertFalse(isRefusal("connect: timed out"))
        assertFalse(isRefusal("connect: io error: Connection refused (os error 111)"))
    }

    @Test
    fun originalErrorIsNeverLost() {
        assertEquals("something odd", failureText("something odd"))
        assertNull(failureAdvice("something odd"))
        assertTrue(failureText("connect: timed out").endsWith("Details: connect: timed out"))
        assertTrue(failureText(Error()).contains("Error"))
    }
}
