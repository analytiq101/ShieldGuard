package com.shieldguard.app.security

enum class RiskLevel { LOW, MODERATE, HIGH }

enum class PermissionGrantState {
    GRANTED,
    NOT_GRANTED,
    SPECIAL_ACCESS_ALLOWED,
    SPECIAL_ACCESS_NOT_ALLOWED,
    SPECIAL_ACCESS_UNKNOWN,
    UNKNOWN
}

data class PermissionAssessment(
    val permission: String,
    val label: String,
    val grantState: PermissionGrantState
)

data class AppRisk(val level: RiskLevel, val score: Int, val indicators: List<String>)

object AppRiskAnalyzer {
    private val sensitivePermissions = linkedMapOf(
        "android.permission.READ_SMS" to "Can read SMS messages",
        "android.permission.RECEIVE_SMS" to "Can receive SMS messages",
        "android.permission.SEND_SMS" to "Can send SMS messages",
        "android.permission.READ_CONTACTS" to "Can read contacts",
        "android.permission.READ_CALL_LOG" to "Can read call history",
        "android.permission.RECORD_AUDIO" to "Can record audio",
        "android.permission.CAMERA" to "Can access the camera",
        "android.permission.ACCESS_FINE_LOCATION" to "Can access precise location",
        "android.permission.ACCESS_BACKGROUND_LOCATION" to "Can access location in background",
        "android.permission.REQUEST_INSTALL_PACKAGES" to "Can request installation of other apps",
        "android.permission.SYSTEM_ALERT_WINDOW" to "Can draw over other apps"
    )

    // These capabilities are controlled through special app access / AppOps, not
    // reliably represented by PackageInfo.REQUESTED_PERMISSION_GRANTED.
    private val specialAccessPermissions = setOf(
        "android.permission.REQUEST_INSTALL_PACKAGES",
        "android.permission.SYSTEM_ALERT_WINDOW"
    )

    fun permissionLabel(permission: String): String? = sensitivePermissions[permission]

    fun isSpecialAccessPermission(permission: String): Boolean =
        permission in specialAccessPermissions

    fun classifyGrantState(permission: String, isGranted: Boolean?): PermissionGrantState {
        if (isSpecialAccessPermission(permission)) return PermissionGrantState.SPECIAL_ACCESS_UNKNOWN
        return when (isGranted) {
            true -> PermissionGrantState.GRANTED
            false -> PermissionGrantState.NOT_GRANTED
            null -> PermissionGrantState.UNKNOWN
        }
    }

    /**
     * Scores declared permissions without grant metadata. Kept for callers that
     * only have a manifest-level permission list; this is intentionally conservative.
     */
    fun analyze(requestedPermissions: Collection<String>): AppRisk =
        analyzeMatches(requestedPermissions.toSet().intersect(sensitivePermissions.keys))

    /**
     * Scores capabilities that may currently be active. Denied runtime permissions
     * are excluded; special access is retained because PackageInfo grant flags do
     * not reliably report its AppOps state. Unknown states are included
     * conservatively rather than silently treating them as denied.
     */
    fun analyzeAssessments(assessments: Collection<PermissionAssessment>): AppRisk {
        val potentiallyActive = assessments.asSequence()
             .filter { it.grantState !in setOf(
                PermissionGrantState.NOT_GRANTED,
                PermissionGrantState.SPECIAL_ACCESS_NOT_ALLOWED
            ) }
            .map { it.permission }
            .filter { it in sensitivePermissions }
            .toSet()
        return analyzeMatches(potentiallyActive)
    }

    private fun analyzeMatches(matches: Set<String>): AppRisk {
        val indicators = matches.mapNotNull(sensitivePermissions::get).toMutableList()
        val hasSms = matches.any { it in setOf(
            "android.permission.READ_SMS",
            "android.permission.RECEIVE_SMS",
            "android.permission.SEND_SMS"
        ) }
        val hasOverlay = "android.permission.SYSTEM_ALERT_WINDOW" in matches
        val hasInstall = "android.permission.REQUEST_INSTALL_PACKAGES" in matches
        var score = matches.size * 8
        if (hasSms && hasOverlay) {
            score += 18
            indicators += "SMS access combined with overlay capability deserves review"
        }
        if (hasInstall && hasOverlay) {
            score += 12
            indicators += "Overlay plus app-install capability deserves review"
        }
        score = score.coerceAtMost(100)
        val level = when {
            score >= 55 -> RiskLevel.HIGH
            score >= 20 -> RiskLevel.MODERATE
            else -> RiskLevel.LOW
        }
        return AppRisk(level, score, indicators.distinct())
    }
}
