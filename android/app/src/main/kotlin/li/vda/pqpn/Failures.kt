package li.vda.pqpn

// First match wins. Patterns match the engine's error text; desktop/pqpn_gui/backend.py has the
// same list for the errors pqpn and nmcli print.
private val FAILURES = listOf(
    "invite is invalid, expired or already used" to
        "This invite has expired or was already used. Ask the gateway administrator for a new one.",
    "does not accept invites" to
        "This gateway does not accept invites. Ask its administrator how to connect.",
    "invalid invite" to
        "This is not a complete PQPN invite. Copy the whole link, or scan its QR code.",
    "identity does not match|SHA-256 mismatch" to
        "This is not the gateway you expected: its identity does not match. Do not continue until the gateway administrator confirms the change.",
    "routes all traffic through itself" to
        "The gateway now wants to route all of this phone's traffic, which you did not approve when joining. If you trust it, join again with a new invite.",
    "certificate|tls error" to
        "The gateway's certificate is not trusted. Ask the gateway administrator for a new invite.",
    "failed to lookup address|name or service not known|no address associated" to
        "The gateway's name could not be found. Check your internet connection.",
    "connection refused" to
        "The gateway is not accepting connections. It may be down.",
    "timed out|unreachable" to
        "The gateway did not answer. Check your internet connection.",
    "stream no longer needed|EOF waiting|rejected tunnel|tunnel closed" to
        "The gateway closed the connection. This device may not be authorized, or its access may have ended. Ask the gateway administrator.",
    "HOST IDENTITY CHANGED" to
        "This screenshare host's identity changed since it was pinned. Do not continue unless the host was intentionally re-keyed; if so, forget its pin under Host trust.",
    "did not present a trusted kuipa fleet seal attestation" to
        "This host did not prove a trusted kuipa fleet seal. Configure its fleet seal or allow TOFU pinning under Host trust.",
    "fleet attestation|unknown seal|signature verification failed" to
        "The host's fleet seal attestation is not valid. Do not connect until the host administrator checks its attestation key.",
    "screenshare is disabled" to
        "Interactive remote graphics (screenshare) is disabled on this gateway.",
    "VPN permission was revoked" to
        "Android no longer allows PQPN to run a VPN. Tap Connect and accept the request.",
).map { (pattern, text) -> Regex(pattern, RegexOption.IGNORE_CASE) to text }

/** Whether the gateway dropped this device as it does one it does not admit. */
fun isRefusal(message: String): Boolean = "stream no longer needed" in message

/** What went wrong and what to do next, or null for an error without advice. */
fun failureAdvice(message: String): String? = FAILURES.firstOrNull { it.first.containsMatchIn(message) }?.second

/** [failureAdvice] with the original error kept as details; the bare error if there is none. */
fun failureText(message: String): String = failureAdvice(message)?.let { "$it\n\nDetails: $message" } ?: message

/** Some Throwables (e.g. UnsatisfiedLinkError) have no message. */
fun failureText(e: Throwable): String = failureText(e.message ?: e.toString())
