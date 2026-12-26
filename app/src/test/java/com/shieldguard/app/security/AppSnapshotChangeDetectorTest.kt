package com.shieldguard.app.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AppSnapshotChangeDetectorTest {
    private fun record(
        packageName: String = "com.example.app",
        version: String = "1",
        signer: String? = "AA",
        requested: Set<String> = setOf("android.permission.INTERNET"),
        granted: Set<String> = emptySet(),
        special: Set<String> = emptySet(),
        versionCode: Long? = 1L
    ) = AppSnapshotRecord(packageName, version, signer, requested, granted, special, versionCode)

    @Test fun firstScanEstablishesBaselineWithoutCallingEveryAppNew() {
        val result = AppSnapshotChangeDetector.compare(
            null,
            mapOf("com.example.app" to record())
        )
        assertFalse(result.baselineEstablished)
        assertEquals(0, result.newlyInstalledCount)
        assertEquals(0, result.removedCount)
        assertTrue(result.changedApps.isEmpty())
    }

    @Test fun unchangedAppsProduceNoChanges() {
        val snapshot = mapOf("com.example.app" to record())
        val result = AppSnapshotChangeDetector.compare(snapshot, snapshot)
        assertTrue(result.baselineEstablished)
        assertTrue(result.changedApps.isEmpty())
    }

    @Test fun detectsNewlyInstalledAndRemovedPackages() {
        val previous = mapOf("com.old.app" to record("com.old.app"))
        val current = mapOf("com.new.app" to record("com.new.app"))
        val result = AppSnapshotChangeDetector.compare(previous, current)
        assertEquals(1, result.newlyInstalledCount)
        assertEquals(1, result.removedCount)
    }

    @Test fun detectsSignerChangeAsHighAttentionIndicator() {
        val previous = mapOf("com.example.app" to record(signer = "AA"))
        val current = mapOf("com.example.app" to record(signer = "BB"))
        val result = AppSnapshotChangeDetector.compare(previous, current)
        assertTrue(result.changedApps.single().changes.any { it.contains("Signing-certificate fingerprint changed") })
    }

    @Test fun doesNotClaimSignerChangedWhenNoPreviousFingerprintExists() {
        val previous = mapOf("com.example.app" to record(signer = null))
        val current = mapOf("com.example.app" to record(signer = "BB"))
        val result = AppSnapshotChangeDetector.compare(previous, current)
        assertTrue(result.changedApps.isEmpty())
    }

    @Test fun warnsWhenPreviouslyKnownSignerFingerprintBecomesUnavailable() {
        val previous = mapOf("com.example.app" to record(signer = "AA"))
        val current = mapOf("com.example.app" to record(signer = null))
        val changes = AppSnapshotChangeDetector.compare(previous, current)
            .changedApps.single().changes
        assertTrue(changes.any { it.contains("fingerprint is unavailable") })
        assertFalse(changes.any { it.contains("fingerprint changed") })
    }

    @Test fun detectsNewPermissionRequestsAndRuntimeGrants() {
        val previous = mapOf("com.example.app" to record())
        val current = mapOf(
            "com.example.app" to record(
                requested = setOf("android.permission.INTERNET", "android.permission.READ_SMS"),
                granted = setOf("android.permission.READ_SMS")
            )
        )
        val changes = AppSnapshotChangeDetector.compare(previous, current).changedApps.single().changes
        assertTrue(changes.any { it.contains("Newly requested permissions") })
        assertTrue(changes.any { it.contains("Newly granted runtime permissions") })
    }

    @Test fun detectsNewlyActiveSpecialAccessSeparatelyFromDeclaredRequests() {
        val previous = mapOf("com.example.app" to record())
        val current = mapOf(
            "com.example.app" to record(special = setOf("android.permission.SYSTEM_ALERT_WINDOW"))
        )
        val changes = AppSnapshotChangeDetector.compare(previous, current).changedApps.single().changes
        assertEquals(1, changes.size)
        assertTrue(changes.single().contains("Newly active special access"))
    }

    @Test fun migratesLegacyBaselineWithoutTreatingNewVersionCodeAsAnUpdate() {
        val previous = mapOf(
            "com.example.app" to record(version = "1.0", versionCode = null)
        )
        val current = mapOf(
            "com.example.app" to record(version = "1.0", versionCode = 99L)
        )
        val result = AppSnapshotChangeDetector.compare(previous, current)
        assertTrue(result.changedApps.isEmpty())
    }

    @Test fun detectsVersionCodeChangesWhenVersionNameIsUnchanged() {
        val previous = mapOf("com.example.app" to record(version = "1.0", versionCode = 10L))
        val current = mapOf("com.example.app" to record(version = "1.0", versionCode = 11L))
        val changes = AppSnapshotChangeDetector.compare(previous, current).changedApps.single().changes
        assertTrue(changes.single().contains("App version code changed"))
    }

    @Test fun detectsVersionChangesWithoutCallingThemMalware() {
        val previous = mapOf("com.example.app" to record(version = "1"))
        val current = mapOf("com.example.app" to record(version = "2"))
        val changes = AppSnapshotChangeDetector.compare(previous, current).changedApps.single().changes
        assertTrue(changes.single().contains("App version changed"))
        assertFalse(changes.any { it.contains("malware", ignoreCase = true) })
    }
}
