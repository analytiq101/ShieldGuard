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

    @Test fun oneSensitivePermissionIsLowAndExplained() {
        val result = AppRiskAnalyzer.analyze(listOf("android.permission.CAMERA"))
        assertEquals(RiskLevel.LOW, result.level)
        assertEquals(8, result.score)
        assertEquals(1, result.indicators.size)
    }

    @Test fun multipleSensitivePermissionsRequireReview() {
        val result = AppRiskAnalyzer.analyze(listOf(
            "android.permission.READ_SMS",
            "android.permission.RECEIVE_SMS",
            "android.permission.SYSTEM_ALERT_WINDOW"
        ))
        assertEquals(RiskLevel.MODERATE, result.level)
        assertTrue(result.score >= 20)
    }

    @Test fun highRiskCombinationIsFlagged() {
        val result = AppRiskAnalyzer.analyze(listOf(
            "android.permission.READ_SMS",
            "android.permission.SEND_SMS",
            "android.permission.RECEIVE_SMS",
            "android.permission.SYSTEM_ALERT_WINDOW",
            "android.permission.REQUEST_INSTALL_PACKAGES",
            "android.permission.CAMERA"
        ))
        assertEquals(RiskLevel.HIGH, result.level)
    }

    @Test fun duplicatePermissionsDoNotIncreaseScore() {
        val once = AppRiskAnalyzer.analyze(listOf("android.permission.CAMERA"))
        val twice = AppRiskAnalyzer.analyze(listOf(
            "android.permission.CAMERA", "android.permission.CAMERA"
        ))
        assertEquals(once.score, twice.score)
    }

    @Test fun runtimePermissionGrantStateIsReportedAccurately() {
        assertEquals(
            PermissionGrantState.GRANTED,
            AppRiskAnalyzer.classifyGrantState("android.permission.CAMERA", true)
        )
        assertEquals(
            PermissionGrantState.NOT_GRANTED,
            AppRiskAnalyzer.classifyGrantState("android.permission.CAMERA", false)
        )
        assertEquals(
            PermissionGrantState.UNKNOWN,
            AppRiskAnalyzer.classifyGrantState("android.permission.CAMERA", null)
        )
    }

    @Test fun specialAccessIsNotMistakenForRuntimeGrant() {
        assertEquals(
            PermissionGrantState.SPECIAL_ACCESS,
            AppRiskAnalyzer.classifyGrantState("android.permission.SYSTEM_ALERT_WINDOW", true)
        )
        assertEquals(
            PermissionGrantState.SPECIAL_ACCESS,
            AppRiskAnalyzer.classifyGrantState("android.permission.REQUEST_INSTALL_PACKAGES", false)
        )
    }
}
