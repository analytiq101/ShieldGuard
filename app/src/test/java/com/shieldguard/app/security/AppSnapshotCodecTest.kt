package com.shieldguard.app.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class AppSnapshotCodecTest {
    private val signer = "A".repeat(64)

    @Test fun decodesAValidBaseline() {
        val decoded = AppSnapshotCodec.decode(
            """[{"package":"com.example.app","version":"1","versionCode":123,"signer":"$signer","requested":["android.permission.INTERNET"],"granted":[],"special":[]}]"""
        )
        assertEquals(setOf("com.example.app"), decoded.keys)
        assertEquals(setOf("android.permission.INTERNET"), decoded.getValue("com.example.app").requestedPermissions)
        assertEquals(123L, decoded.getValue("com.example.app").versionCode)
    }

    @Test fun acceptsLegacyBaselineWithoutVersionCodeForSafeMigration() {
        val decoded = AppSnapshotCodec.decode(
            """[{"package":"com.example.app","version":"1","signer":"","requested":[],"granted":[],"special":[]}]"""
        )
        assertEquals(null, decoded.getValue("com.example.app").versionCode)
    }

    @Test fun rejectsNonIntegerVersionCode() {
        for (value in listOf("1.5", "\"bad\"")) {
            assertThrows(IllegalArgumentException::class.java) {
                AppSnapshotCodec.decode(
                    """[{"package":"com.example.app","version":"1","versionCode":$value,"signer":"","requested":[],"granted":[],"special":[]}]"""
                )
            }
        }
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

    @Test fun rejectsOversizedPermissionValuesBeforeTheyCanBecomeAPersistedBaseline() {
        val record = AppSnapshotRecord(
            packageName = "com.example.app",
            versionName = "1",
            signerSha256 = signer,
            requestedPermissions = setOf("x".repeat(AppSnapshotCodec.MAX_FIELD_LENGTH + 1)),
            grantedPermissions = emptySet(),
            activeSpecialAccess = emptySet(),
            versionCode = 1L
        )
        assertThrows(IllegalArgumentException::class.java) {
            AppSnapshotCodec.validateRecord(record)
        }
    }

    @Test fun rejectsNegativeVersionCodeBeforePersistence() {
        val record = AppSnapshotRecord(
            packageName = "com.example.app",
            versionName = "1",
            signerSha256 = signer,
            requestedPermissions = emptySet(),
            grantedPermissions = emptySet(),
            activeSpecialAccess = emptySet(),
            versionCode = -1L
        )
        assertThrows(IllegalArgumentException::class.java) {
            AppSnapshotCodec.validateRecord(record)
        }
    }

    @Test fun rejectsNonStringPackageNames() {
        assertThrows(IllegalArgumentException::class.java) {
            AppSnapshotCodec.decode("""[{"package":42,"version":"1","signer":"","requested":[],"granted":[],"special":[]}]""")
        }
    }
}
