package com.shieldguard.app.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class AppSnapshotCodecTest {
    private val signer = "A".repeat(64)

    @Test fun decodesAValidBaseline() {
        val decoded = AppSnapshotCodec.decode(
            """[{"package":"com.example.app","version":"1","signer":"$signer","requested":["android.permission.INTERNET"],"granted":[],"special":[]}]"""
        )
        assertEquals(setOf("com.example.app"), decoded.keys)
        assertEquals(setOf("android.permission.INTERNET"), decoded.getValue("com.example.app").requestedPermissions)
    }

    @Test fun rejectsMalformedJson() {
        assertThrows(Exception::class.java) { AppSnapshotCodec.decode("[") }
    }

    @Test fun rejectsDuplicatePackageRecords() {
        val record = """{"package":"com.example.app","version":"1","signer":"","requested":[],"granted":[],"special":[]}"""
        assertThrows(IllegalArgumentException::class.java) {
            AppSnapshotCodec.decode("[$record,$record]")
        }
    }

    @Test fun rejectsMissingPermissionArraysInsteadOfSilentlyDroppingThem() {
        assertThrows(Exception::class.java) {
            AppSnapshotCodec.decode("""[{"package":"com.example.app","version":"1","signer":"","requested":[],"granted":[]}]""")
        }
    }

    @Test fun rejectsMalformedSignerFingerprint() {
        assertThrows(IllegalArgumentException::class.java) {
            AppSnapshotCodec.decode("""[{"package":"com.example.app","version":"1","signer":"AA","requested":[],"granted":[],"special":[]}]""")
        }
    }

    @Test fun rejectsOversizedSnapshotBeforeParsing() {
        val oversized = " ".repeat(AppSnapshotCodec.MAX_SNAPSHOT_BYTES + 1)
        assertThrows(IllegalArgumentException::class.java) {
            AppSnapshotCodec.decode(oversized)
        }
    }

    @Test fun rejectsNonStringPermissionEntries() {
        assertThrows(IllegalArgumentException::class.java) {
            AppSnapshotCodec.decode("""[{"package":"com.example.app","version":"1","signer":"","requested":[42],"granted":[],"special":[]}]""")
        }
    }

    @Test fun rejectsDuplicatePermissionEntries() {
        assertThrows(IllegalArgumentException::class.java) {
            AppSnapshotCodec.decode("""[{"package":"com.example.app","version":"1","signer":"","requested":["android.permission.INTERNET","android.permission.INTERNET"],"granted":[],"special":[]}]""")
        }
    }

    @Test fun rejectsNonStringPackageNames() {
        assertThrows(IllegalArgumentException::class.java) {
            AppSnapshotCodec.decode("""[{"package":42,"version":"1","signer":"","requested":[],"granted":[],"special":[]}]""")
        }
    }
}
