package com.shieldguard.app.security

enum class RiskLevel { LOW, MODERATE, HIGH }
data class AppRisk(val level: RiskLevel, val score: Int, val indicators: List<String>)

object PermissionGrantClassifier {
    const val SYSTEM_ALERT_WINDOW = "android.permission.SYSTEM_ALERT_WINDOW"
    const val REQUEST_INSTALL_PACKAGES = "android.permission.REQUEST_INSTALL_PACKAGES"

    private val specialAccessPermissions = setOf(
        SYSTEM_ALERT_WINDOW,
        REQUEST_INSTALL_PACKAGES,
        "android.permission.WRITE_SETTINGS",
        "android.permission.PACKAGE_USAGE_STATS",
        "android.permission.MANAGE_EXTERNAL_STORAGE"
    )

    /** Runtime grants come from PackageInfo flags; special access is checked through AppOps. */
    fun runtimeGranted(
        requestedPermissions: List<String>,
        permissionFlags: IntArray
    ): List<String> = requestedPermissions.filterIndexed { index, permission ->
        permission !in specialAccessPermissions &&
            ((permissionFlags.getOrNull(index) ?: 0) and
                android.content.pm.PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0
    }

    fun declaredSpecialAccess(requestedPermissions: List<String>): List<String> =
        requestedPermissions.filter { it in specialAccessPermissions }.distinct()
}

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
        PermissionGrantClassifier.REQUEST_INSTALL_PACKAGES to "Can request installation of other apps",
        PermissionGrantClassifier.SYSTEM_ALERT_WINDOW to "Can draw over other apps",
        "android.permission.WRITE_SETTINGS" to "Can modify protected system settings",
        "android.permission.PACKAGE_USAGE_STATS" to "Can view app-usage history",
        "android.permission.MANAGE_EXTERNAL_STORAGE" to "Can access shared storage broadly"
    )

    /** Only pass runtime grants and special access confirmed active by AppOps. */
    fun analyze(
        grantedRuntimePermissions: Collection<String>,
        activeSpecialAccessPermissions: Collection<String> = emptyList()
    ): AppRisk {
        val matches = (grantedRuntimePermissions + activeSpecialAccessPermissions)
            .toSet()
            .intersect(sensitivePermissions.keys)
        val indicators = matches.mapNotNull(sensitivePermissions::get).toMutableList()
        val hasSms = matches.any { it in setOf(
            "android.permission.READ_SMS",
            "android.permission.RECEIVE_SMS",
            "android.permission.SEND_SMS"
        ) }
        val hasOverlay = PermissionGrantClassifier.SYSTEM_ALERT_WINDOW in matches
        val hasInstall = PermissionGrantClassifier.REQUEST_INSTALL_PACKAGES in matches
        var score = matches.size * 8
        if (hasSms && hasOverlay) {
            score += 18
            indicators += "SMS access combined with active overlay access deserves review"
        }
        if (hasInstall && hasOverlay) {
            score += 12
            indicators += "Active overlay plus app-install access deserves review"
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
