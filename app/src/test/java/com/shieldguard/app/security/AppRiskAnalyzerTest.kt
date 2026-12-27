package com.shieldguard.app.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class AppRiskAnalyzerTest {
    @Test fun enabledAccessibilityServiceAddsReviewIndicatorButIsNotMalwareVerdict() {
        val result = AppRiskAnalyzer.analyzeAssessments(emptyList(), accessibilityServiceEnabled = true)
        assertEquals(RiskLevel.LOW, result.level)
        assertEquals(15, result.score)
        assertTrue(result.indicators.any { it.contains("accessibility service", ignoreCase = true) })
    }

    @Test fun disabledAccessibilityServiceDoesNotChangeRisk() {
        val result = AppRiskAnalyzer.analyzeAssessments(emptyList(), accessibilityServiceEnabled = false)
        assertEquals(0, result.score)
        assertTrue(result.indicators.isEmpty())
    }

    @Test fun unavailableAccessibilityServiceStatusDoesNotInventFinding() {
        val result = AppRiskAnalyzer.analyzeAssessments(emptyList(), accessibilityServiceEnabled = null)
        assertEquals(0, result.score)
        assertTrue(result.indicators.isEmpty())
    }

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
            PermissionGrantState.SPECIAL_ACCESS_UNKNOWN,
            AppRiskAnalyzer.classifyGrantState("android.permission.SYSTEM_ALERT_WINDOW", true)
        )
        assertEquals(
            PermissionGrantState.SPECIAL_ACCESS_UNKNOWN,
            AppRiskAnalyzer.classifyGrantState("android.permission.REQUEST_INSTALL_PACKAGES", false)
        )
    }

    @Test fun deniedRuntimePermissionDoesNotIncreaseActiveRiskScore() {
        val result = AppRiskAnalyzer.analyzeAssessments(listOf(
            PermissionAssessment(
                "android.permission.CAMERA", "Can access the camera",
                PermissionGrantState.NOT_GRANTED
            )
        ))
        assertEquals(0, result.score)
        assertTrue(result.indicators.isEmpty())
    }

    @Test fun grantedRuntimePermissionContributesToActiveRiskScore() {
        val result = AppRiskAnalyzer.analyzeAssessments(listOf(
            PermissionAssessment(
                "android.permission.CAMERA", "Can access the camera",
                PermissionGrantState.GRANTED
            )
        ))
        assertEquals(8, result.score)
        assertEquals(1, result.indicators.size)
    }

    @Test fun unknownGrantStateIsIncludedConservatively() {
        val result = AppRiskAnalyzer.analyzeAssessments(listOf(
            PermissionAssessment(
                "android.permission.RECORD_AUDIO", "Can record audio",
                PermissionGrantState.UNKNOWN
            )
        ))
        assertEquals(8, result.score)
    }

    @Test fun unknownSpecialAccessIsIncludedConservatively() {
        val result = AppRiskAnalyzer.analyzeAssessments(listOf(
            PermissionAssessment(
                "android.permission.SYSTEM_ALERT_WINDOW", "Can draw over other apps",
                PermissionGrantState.SPECIAL_ACCESS_UNKNOWN
            )
        ))
        assertEquals(8, result.score)
    }

    @Test fun allowedSpecialAccessContributesToRisk() {
        val result = AppRiskAnalyzer.analyzeAssessments(listOf(
            PermissionAssessment("android.permission.SYSTEM_ALERT_WINDOW", "Overlay",
                PermissionGrantState.SPECIAL_ACCESS_ALLOWED)
        ))
        assertEquals(8, result.score)
    }

    @Test fun deniedSpecialAccessDoesNotContributeToRisk() {
        val result = AppRiskAnalyzer.analyzeAssessments(listOf(
            PermissionAssessment("android.permission.SYSTEM_ALERT_WINDOW", "Overlay",
                PermissionGrantState.SPECIAL_ACCESS_NOT_ALLOWED)
        ))
        assertEquals(0, result.score)
    }

    @Test fun newerMediaAndNearbyPermissionsAreRecognized() {
        listOf("android.permission.READ_MEDIA_IMAGES", "android.permission.READ_MEDIA_VIDEO",
            "android.permission.BLUETOOTH_SCAN", "android.permission.NEARBY_WIFI_DEVICES",
            "android.permission.MANAGE_EXTERNAL_STORAGE").forEach {
            assertTrue("Missing risk label for $it", AppRiskAnalyzer.permissionLabel(it) != null)
        }
    }

    @Test fun allFilesAccessUsesSpecialAccessAssessment() {
        assertTrue(AppRiskAnalyzer.isSpecialAccessPermission("android.permission.MANAGE_EXTERNAL_STORAGE"))
        assertEquals(PermissionGrantState.SPECIAL_ACCESS_UNKNOWN,
            AppRiskAnalyzer.classifyGrantState("android.permission.MANAGE_EXTERNAL_STORAGE", true))
    }

    @Test fun combinedSmsReadAndSendCapabilitiesAddSpecificIndicator() {
        val result = AppRiskAnalyzer.analyze(listOf("android.permission.READ_SMS", "android.permission.SEND_SMS"))
        assertTrue(result.indicators.any { it.contains("SMS reading and sending") })
        assertEquals(24, result.score)
        assertEquals(RiskLevel.MODERATE, result.level)
    }

    @Test fun preciseBackgroundLocationCombinationIsHighlighted() {
        val result = AppRiskAnalyzer.analyze(listOf("android.permission.ACCESS_FINE_LOCATION", "android.permission.ACCESS_BACKGROUND_LOCATION"))
        assertTrue(result.indicators.any { it.contains("persistent location collection") })
        assertEquals(26, result.score)
        assertEquals(RiskLevel.MODERATE, result.level)
    }

    @Test fun unknownInstallAccessIsIncludedConservatively() {
        val result = AppRiskAnalyzer.analyzeAssessments(listOf(
            PermissionAssessment("android.permission.REQUEST_INSTALL_PACKAGES", "Install",
                PermissionGrantState.SPECIAL_ACCESS_UNKNOWN)
        ))
        assertEquals(8, result.score)
    }
    @Test fun overlayAndInstallCapabilitiesProvideSpecificRemediation() {
        val result = AppRiskAnalyzer.analyze(listOf(
            "android.permission.SYSTEM_ALERT_WINDOW",
            "android.permission.REQUEST_INSTALL_PACKAGES"
        ))
        assertTrue(result.recommendations.any { it.contains("Display over other apps") })
        assertTrue(result.recommendations.any { it.contains("Install unknown apps") })
        assertTrue(result.recommendations.any { it.contains("publisher") })
    }

    @Test fun backgroundLocationProvidesLeastPrivilegeGuidance() {
        val result = AppRiskAnalyzer.analyze(listOf(
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.ACCESS_BACKGROUND_LOCATION"
        ))
        assertTrue(result.recommendations.any { it.contains("Allow only while using") })
    }

    @Test fun noSensitiveCapabilitiesProducesNoPermissionRemediation() {
        val result = AppRiskAnalyzer.analyze(listOf("android.permission.INTERNET"))
        assertTrue(result.recommendations.isEmpty())
    }

}
