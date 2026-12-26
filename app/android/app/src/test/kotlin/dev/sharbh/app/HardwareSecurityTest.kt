package dev.sharbh.app

import dev.sharbh.app.security.HardwareSecurity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test
import java.util.Base64

class HardwareSecurityTest {
    @Test
    fun canonicalApprovalPayloadRejectsDelimitersAndControlChars() {
        val ok = HardwareSecurity.canonicalApprovalPayload(
            approvalId = "ap-123",
            allow = true,
            deviceId = "dev-1",
            nonce = "n-42",
        )
        assertEquals("srx-approve-v1|ap-123|true|dev-1|n-42", String(ok, Charsets.UTF_8))

        for (bad in listOf("", "ap|forged", "ap\nline", "ap\u0000nul")) {
            assertThrows(IllegalArgumentException::class.java) {
                HardwareSecurity.canonicalApprovalPayload(bad, true, "dev-1", "n-42")
            }
            assertThrows(IllegalArgumentException::class.java) {
                HardwareSecurity.canonicalApprovalPayload("ap-1", true, bad, "n-42")
            }
            assertThrows(IllegalArgumentException::class.java) {
                HardwareSecurity.canonicalApprovalPayload("ap-1", true, "dev-1", bad)
            }
        }
    }

    @Test
    fun decryptTokenFailsClosedOnMalformedInputs() {
        val enc = Base64.getEncoder()
        val iv12 = enc.encodeToString(ByteArray(12) { 1 })
        val iv8 = enc.encodeToString(ByteArray(8) { 1 })
        val ct15 = enc.encodeToString(ByteArray(15) { 2 })
        val ct16 = enc.encodeToString(ByteArray(16) { 2 })

        assertNull(HardwareSecurity.decryptToken(""))
        assertNull(HardwareSecurity.decryptToken("no-colon"))
        assertNull(HardwareSecurity.decryptToken("a:b:c"))
        assertNull(HardwareSecurity.decryptToken("not*valid*b64:$ct16"))
        assertNull(HardwareSecurity.decryptToken("$iv12:not*valid*b64"))
        assertNull(HardwareSecurity.decryptToken("$iv8:$ct16"))
        assertNull(HardwareSecurity.decryptToken("$iv12:$ct15"))
        // Even with structurally valid IV+CT, unavailable Keystore on host JVM returns null instead of throwing.
        assertNull(HardwareSecurity.decryptToken("$iv12:$ct16"))
    }
}
