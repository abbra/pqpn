package li.vda.pqpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test
import uniffi.pqpn_android.ScreenshareFleetSeal
import uniffi.pqpn_android.ScreenshareTofuPolicy
import uniffi.pqpn_android.ScreenshareTrust

class ScreenshareStoreTest {
    @Test
    fun normalizeSealIdAcceptsHexAndDashesAndRejectsMalformed() {
        assertEquals("0123456789abcdef0123456789abcdef", normalizeSealId("01234567-89AB-CDEF-0123-456789abcdef"))
        assertNull(normalizeSealId("0123"))
        assertNull(normalizeSealId("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"))
    }

    @Test
    fun validateFleetSealRejectsBadFieldsAndNormalizesPeerId() {
        val peer = "AB".repeat(32)
        val (seal, err) = validateFleetSeal(" corp-hosts ", "42".repeat(16), peer)
        assertNull(err)
        assertEquals(ScreenshareFleetSeal("corp-hosts", "42".repeat(16), "ab".repeat(32)), seal)

        val (badName, nameErr) = validateFleetSeal("  ", "42".repeat(16), peer)
        assertNull(badName)
        assertNotNull(nameErr)

        val (badSeal, sealErr) = validateFleetSeal("corp", "not-hex", peer)
        assertNull(badSeal)
        assertNotNull(sealErr)

        val (badKey, keyErr) = validateFleetSeal("corp", "42".repeat(16), "bad key with spaces!")
        assertNull(badKey)
        assertNotNull(keyErr)

        // Standard base64 with embedded whitespace/newlines is normalized cleanly.
        val (b64Seal, b64Err) = validateFleetSeal("corp-b64", "42".repeat(16), "QUJDREVGR0hJ\nSktMTU5PUA==")
        assertNull(b64Err)
        assertEquals("QUJDREVGR0hJSktMTU5PUA==", b64Seal?.pubkeyOrPeerId)

        // URL-safe base64 ('-' / '_') and unaligned padding are rejected to match Rust STANDARD base64.
        val (urlSafe, urlErr) = validateFleetSeal("corp-url", "42".repeat(16), "ABCD_EFG-HIJKLMN")
        assertNull(urlSafe)
        assertNotNull(urlErr)

        val (badPad, padErr) = validateFleetSeal("corp-pad", "42".repeat(16), "QUJDREVGR0hJSktM=")
        assertNull(badPad)
        assertNotNull(padErr)
    }

    @Test
    fun resolveInitialTrustPlanIsFailClosedAcrossModes() {
        val seal = ScreenshareFleetSeal("corp", "42".repeat(16), "ab".repeat(32))
        val pinnedPeer = "cd".repeat(32)
        val pin = PinnedScreenshareHost("client2", pinnedPeer, 1000L)

        // Strict KuipaSeal never prompts TOFU.
        assertEquals(
            InitialTrustPlan.ConnectNow(ScreenshareTrust.KuipaSeal(listOf(seal)), promptTofuIfUnattested = false),
            resolveInitialTrustPlan(ScreenshareTrustConfig(ScreenshareTrustModePref.KUIPA_SEAL, listOf(seal)), "client2"),
        )

        // TOFU prompts for an unseen host and requires exact pin for a known host.
        assertEquals(
            InitialTrustPlan.PromptTofu,
            resolveInitialTrustPlan(ScreenshareTrustConfig(ScreenshareTrustModePref.TOFU), "client2"),
        )
        assertEquals(
            InitialTrustPlan.ConnectNow(
                ScreenshareTrust.Tofu(ScreenshareTofuPolicy.RequirePinned(pinnedPeer)),
                promptTofuIfUnattested = false,
            ),
            resolveInitialTrustPlan(
                ScreenshareTrustConfig(ScreenshareTrustModePref.TOFU, pinnedHosts = listOf(pin)),
                "CLIENT2",
            ),
        )

        // KuipaSealOrTofu with fleet seals probes KuipaSeal first without auto-pinning.
        assertEquals(
            InitialTrustPlan.ConnectNow(ScreenshareTrust.KuipaSeal(listOf(seal)), promptTofuIfUnattested = true),
            resolveInitialTrustPlan(
                ScreenshareTrustConfig(ScreenshareTrustModePref.KUIPA_SEAL_OR_TOFU, fleetSeals = listOf(seal)),
                "client2",
            ),
        )

        // KuipaSealOrTofu without seals and without a pin asks TOFU immediately.
        assertEquals(
            InitialTrustPlan.PromptTofu,
            resolveInitialTrustPlan(ScreenshareTrustConfig(ScreenshareTrustModePref.KUIPA_SEAL_OR_TOFU), "client2"),
        )
    }

    @Test
    fun trustModeFromWireSupportsStableAndLegacyIdentifiers() {
        assertEquals(ScreenshareTrustModePref.KUIPA_SEAL, ScreenshareTrustModePref.fromWire("kuipa_seal"))
        assertEquals(ScreenshareTrustModePref.KUIPA_SEAL, ScreenshareTrustModePref.fromWire("KUIPA_SEAL"))
        assertEquals(ScreenshareTrustModePref.TOFU, ScreenshareTrustModePref.fromWire("tofu"))
        assertEquals(ScreenshareTrustModePref.KUIPA_SEAL_OR_TOFU, ScreenshareTrustModePref.fromWire("unknown"))
    }
}
