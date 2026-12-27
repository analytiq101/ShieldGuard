package com.shieldguard.app.security

enum class RiskLevel { LOW, MODERATE, HIGH }
enum class PermissionGrantState {
    GRANTED, NOT_GRANTED, SPECIAL_ACCESS_ALLOWED, SPECIAL_ACCESS_NOT_ALLOWED,
    SPECIAL_ACCESS_UNKNOWN, UNKNOWN
}
data class PermissionAssessment(val permission: String, val label: String, val grantState: PermissionGrantState)
data class AppRisk(
    val level: RiskLevel,
    val score: Int,
    val indicators: List<String>,
    val recommendations: List<String> = emptyList()
)

object AppRiskAnalyzer {
    private val sensitivePermissions = linkedMapOf(
        "android.permission.READ_SMS" to "Can read SMS messages",
        "android.permission.RECEIVE_SMS" to "Can receive SMS messages",
        "android.permission.SEND_SMS" to "Can send SMS messages",
        "android.permission.READ_CONTACTS" to "Can read contacts",
        "android.permission.WRITE_CONTACTS" to "Can modify contacts",
        "android.permission.READ_CALL_LOG" to "Can read call history",
        "android.permission.WRITE_CALL_LOG" to "Can modify call history",
        "android.permission.CALL_PHONE" to "Can place phone calls",
        "android.permission.READ_PHONE_STATE" to "Can access phone state and identifiers",
        "android.permission.READ_PHONE_NUMBERS" to "Can access phone numbers",
        "android.permission.ANSWER_PHONE_CALLS" to "Can answer phone calls",
        "android.permission.RECORD_AUDIO" to "Can record audio",
        "android.permission.CAMERA" to "Can access the camera",
        "android.permission.ACCESS_FINE_LOCATION" to "Can access precise location",
        "android.permission.ACCESS_COARSE_LOCATION" to "Can access approximate location",
        "android.permission.ACCESS_BACKGROUND_LOCATION" to "Can access location in background",
        "android.permission.BODY_SENSORS" to "Can access body sensor data",
        "android.permission.ACTIVITY_RECOGNITION" to "Can access physical activity data",
        "android.permission.READ_MEDIA_IMAGES" to "Can read shared images",
        "android.permission.READ_MEDIA_VIDEO" to "Can read shared videos",
        "android.permission.READ_MEDIA_AUDIO" to "Can read shared audio",
        "android.permission.READ_MEDIA_VISUAL_USER_SELECTED" to "Can access user-selected visual media",
        "android.permission.MANAGE_EXTERNAL_STORAGE" to "Can manage files across shared storage",
        "android.permission.BLUETOOTH_SCAN" to "Can scan for nearby Bluetooth devices",
        "android.permission.BLUETOOTH_CONNECT" to "Can connect to nearby Bluetooth devices",
        "android.permission.BLUETOOTH_ADVERTISE" to "Can advertise to nearby Bluetooth devices",
        "android.permission.NEARBY_WIFI_DEVICES" to "Can discover nearby Wi-Fi devices",
        "android.permission.POST_NOTIFICATIONS" to "Can post notifications",
        "android.permission.REQUEST_INSTALL_PACKAGES" to "Can request installation of other apps",
        "android.permission.SYSTEM_ALERT_WINDOW" to "Can draw over other apps"
    )
    private val specialAccessPermissions = setOf(
        "android.permission.REQUEST_INSTALL_PACKAGES",
        "android.permission.SYSTEM_ALERT_WINDOW",
        "android.permission.MANAGE_EXTERNAL_STORAGE"
    )
    fun permissionLabel(permission: String): String? = sensitivePermissions[permission]
    fun isSpecialAccessPermission(permission: String): Boolean = permission in specialAccessPermissions
    fun classifyGrantState(permission: String, isGranted: Boolean?): PermissionGrantState {
        if (isSpecialAccessPermission(permission)) return PermissionGrantState.SPECIAL_ACCESS_UNKNOWN
        return when (isGranted) {
            true -> PermissionGrantState.GRANTED
            false -> PermissionGrantState.NOT_GRANTED
            null -> PermissionGrantState.UNKNOWN
        }
    }
    fun analyze(requestedPermissions: Collection<String>): AppRisk =
        analyzeMatches(requestedPermissions.toSet().intersect(sensitivePermissions.keys), false)
    fun analyzeAssessments(
        assessments: Collection<PermissionAssessment>,
        accessibilityServiceEnabled: Boolean? = false
    ): AppRisk {
        val active = assessments.asSequence()
            .filter { it.grantState !in setOf(PermissionGrantState.NOT_GRANTED, PermissionGrantState.SPECIAL_ACCESS_NOT_ALLOWED) }
            .map { it.permission }
            .filter { it in sensitivePermissions }
            .toSet()
        return analyzeMatches(active, accessibilityServiceEnabled == true)
    }
    private fun analyzeMatches(matches: Set<String>, accessibilityServiceEnabled: Boolean): AppRisk {
        val indicators = matches.mapNotNull(sensitivePermissions::get).toMutableList()
        var score = matches.size * 8
        if (accessibilityServiceEnabled) {
            score += 15
            indicators += "Enabled accessibility service — review its declared capabilities and trust"
        }
        val hasSms = matches.any { it in setOf("android.permission.READ_SMS", "android.permission.RECEIVE_SMS", "android.permission.SEND_SMS") }
        val overlay = "android.permission.SYSTEM_ALERT_WINDOW" in matches
        val install = "android.permission.REQUEST_INSTALL_PACKAGES" in matches
        if (hasSms && overlay) { score += 18; indicators += "SMS access combined with overlay capability deserves review" }
        if (install && overlay) { score += 12; indicators += "Overlay plus app-install capability deserves review" }
        val readsSms = "android.permission.READ_SMS" in matches
        val sendsSms = "android.permission.SEND_SMS" in matches
        if (readsSms && sendsSms && !overlay) {
            score += 8
            indicators += "Combined SMS reading and sending capability deserves review"
        }
        val preciseLocation = "android.permission.ACCESS_FINE_LOCATION" in matches
        val backgroundLocation = "android.permission.ACCESS_BACKGROUND_LOCATION" in matches
        if (preciseLocation && backgroundLocation) {
            score += 10
            indicators += "Precise location plus background access enables persistent location collection"
        }
        score = score.coerceAtMost(100)
        val level = when { score >= 55 -> RiskLevel.HIGH; score >= 20 -> RiskLevel.MODERATE; else -> RiskLevel.LOW }
        val recommendations = buildList {
            if (matches.any { it in setOf("android.permission.READ_SMS", "android.permission.RECEIVE_SMS", "android.permission.SEND_SMS") }) {
                add("Review SMS access in Android app settings; revoke it if messaging features do not require it.")
            }
            if ("android.permission.SYSTEM_ALERT_WINDOW" in matches) {
                add("Review “Display over other apps” access and disable it for apps that do not clearly need overlays.")
            }
            if ("android.permission.REQUEST_INSTALL_PACKAGES" in matches) {
                add("Review “Install unknown apps” access and keep it disabled unless you deliberately install from this app.")
            }
            if ("android.permission.MANAGE_EXTERNAL_STORAGE" in matches) {
                add("Review all-files access; prefer apps that use Android’s file picker or scoped media access.")
            }
            if ("android.permission.ACCESS_BACKGROUND_LOCATION" in matches) {
                add("Review background-location access and change it to “Allow only while using” when possible.")
            }
            if ("android.permission.CAMERA" in matches || "android.permission.RECORD_AUDIO" in matches) {
                add("Review camera and microphone access; revoke permissions when the app’s core function does not need them.")
            }
            if ("android.permission.ACCESS_FINE_LOCATION" in matches || "android.permission.ACCESS_COARSE_LOCATION" in matches) {
                add("Review location access and prefer approximate location when precise location is unnecessary.")
            }
            if (accessibilityServiceEnabled) {
                add("Open Android Accessibility settings and verify that the enabled service is from a publisher you trust.")
            }
            if (matches.isNotEmpty() || accessibilityServiceEnabled) {
                add("Check the app’s publisher and installation source; permissions alone do not establish malicious behavior.")
            }
        }.distinct()
        return AppRisk(level, score, indicators.distinct(), recommendations)
    }
}
