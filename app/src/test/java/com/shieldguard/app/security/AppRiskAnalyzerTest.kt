package com.shieldguard.app.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class AppRiskAnalyzerTest {
    @Test fun noSensitivePermissionsIsLow() {
        val result = AppRiskAnalyzer.analyze(listOf("android.permission.INTERNET"))
        assertEquals(RiskLevel.LOW, result.level)
        assertEquals(0, result.score)
        assertTrue(result.indicators.isEmpty())
    }

    @Test fun oneGrantedRuntimePermissionIsLowAndExplained() {
        val result = AppRiskAnalyzer.analyze(listOf("android.permission.CAMERA"))
        assertEquals(RiskLevel.LOW, result.level)
        assertEquals(8, result.score)
        assertEquals(1, result.indicators.size)
    }

    @Test fun specialAccessIsNotInferredFromDeclaredPermission() {
        val result = AppRiskAnalyzer.analyze(
            grantedRuntimePermissions = emptyList(),
            activeSpecialAccessPermissions = emptyList()
        )
        assertEquals(0, result.score)
        assertTrue(result.indicators.isEmpty())
    }

    @Test fun activeSpecialAccessContributesToRisk() {
        val result = AppRiskAnalyzer.analyze(
            grantedRuntimePermissions = emptyList(),
            activeSpecialAccessPermissions = listOf(
                PermissionGrantClassifier.SYSTEM_ALERT_WINDOW
            )
        )
        assertEquals(8, result.score)
        assertEquals(1, result.indicators.size)
    }

    @Test fun multipleSensitivePermissionsRequireReview() {
        val result = AppRiskAnalyzer.analyze(
            grantedRuntimePermissions = listOf(
                "android.permission.READ_SMS",
                "android.permission.RECEIVE_SMS"
            ),
            activeSpecialAccessPermissions = listOf(
                PermissionGrantClassifier.SYSTEM_ALERT_WINDOW
            )
        )
        assertEquals(RiskLevel.MODERATE, result.level)
        assertTrue(result.score >= 20)
    }

    @Test fun highRiskCombinationIsFlagged() {
        val result = AppRiskAnalyzer.analyze(
            grantedRuntimePermissions = listOf(
                "android.permission.READ_SMS",
                "android.permission.SEND_SMS",
                "android.permission.RECEIVE_SMS",
                "android.permission.CAMERA"
            ),
            activeSpecialAccessPermissions = listOf(
                PermissionGrantClassifier.SYSTEM_ALERT_WINDOW,
                PermissionGrantClassifier.REQUEST_INSTALL_PACKAGES
            )
        )
        assertEquals(RiskLevel.HIGH, result.level)
    }

    @Test fun duplicatePermissionsDoNotIncreaseScore() {
        val once = AppRiskAnalyzer.analyze(listOf("android.permission.CAMERA"))
        val twice = AppRiskAnalyzer.analyze(listOf(
            "android.permission.CAMERA", "android.permission.CAMERA"
        ))
        assertEquals(once.score, twice.score)
    }

    @Test fun runtimeGrantClassifierUsesMatchingPermissionFlagAndExcludesSpecialAccess() {
        val requested = listOf(
            "android.permission.CAMERA",
            PermissionGrantClassifier.SYSTEM_ALERT_WINDOW,
            PermissionGrantClassifier.REQUEST_INSTALL_PACKAGES,
            "android.permission.WRITE_SETTINGS",
            "android.permission.PACKAGE_USAGE_STATS",
            "android.permission.MANAGE_EXTERNAL_STORAGE",
            "android.permission.READ_CONTACTS"
        )
        val flags = intArrayOf(
            android.content.pm.PackageInfo.REQUESTED_PERMISSION_GRANTED,
            android.content.pm.PackageInfo.REQUESTED_PERMISSION_GRANTED,
            android.content.pm.PackageInfo.REQUESTED_PERMISSION_GRANTED,
            android.content.pm.PackageInfo.REQUESTED_PERMISSION_GRANTED,
            android.content.pm.PackageInfo.REQUESTED_PERMISSION_GRANTED,
            android.content.pm.PackageInfo.REQUESTED_PERMISSION_GRANTED,
            0
        )
        assertEquals(
            listOf("android.permission.CAMERA"),
            PermissionGrantClassifier.runtimeGranted(requested, flags)
        )
        assertEquals(
            listOf(
                PermissionGrantClassifier.SYSTEM_ALERT_WINDOW,
                PermissionGrantClassifier.REQUEST_INSTALL_PACKAGES,
                "android.permission.WRITE_SETTINGS",
                "android.permission.PACKAGE_USAGE_STATS",
                "android.permission.MANAGE_EXTERNAL_STORAGE"
            ),
            PermissionGrantClassifier.declaredSpecialAccess(requested)
        )
    }

    @Test fun activeAdditionalSpecialAccessPermissionsContributeToRisk() {
        val result = AppRiskAnalyzer.analyze(
            grantedRuntimePermissions = emptyList(),
            activeSpecialAccessPermissions = listOf(
                "android.permission.WRITE_SETTINGS",
                "android.permission.PACKAGE_USAGE_STATS",
                "android.permission.MANAGE_EXTERNAL_STORAGE"
            )
        )
        assertEquals(24, result.score)
        assertEquals(3, result.indicators.size)
    }

    @Test fun missingPermissionFlagsFailClosed() {
        val requested = listOf(
            "android.permission.CAMERA",
            "android.permission.READ_CONTACTS"
        )
        assertTrue(PermissionGrantClassifier.runtimeGranted(requested, intArrayOf()).isEmpty())
    }
}
