package com.shieldguard.app.security

/** Network metadata available through Android's normal network-state API. */
data class NetworkSnapshot(
    val isWifi: Boolean,
    val isVpn: Boolean,
    val hasInternetCapability: Boolean,
    val isValidated: Boolean,
    val isCaptivePortal: Boolean,
    val isMetered: Boolean
)

enum class NetworkPostureLevel { INFO, REVIEW, WARNING }

data class NetworkPostureAssessment(
    val level: NetworkPostureLevel,
    val findings: List<String>
)

object NetworkPostureAnalyzer {
    fun assess(snapshot: NetworkSnapshot): NetworkPostureAssessment {
        val findings = mutableListOf<String>()
        var level = NetworkPostureLevel.INFO

        if (snapshot.isCaptivePortal) {
            level = NetworkPostureLevel.WARNING
            findings += "A captive portal is reported. Avoid entering sensitive details unless you trust the network operator."
        }
        if (snapshot.isWifi && !snapshot.isValidated && !snapshot.isCaptivePortal) {
            if (level != NetworkPostureLevel.WARNING) level = NetworkPostureLevel.REVIEW
            findings += "Wi-Fi is connected but Android has not validated internet connectivity."
        }
        if (!snapshot.hasInternetCapability) {
            findings += "Android does not report general internet capability for this network."
        }
        if (snapshot.isMetered) {
            findings += "The network is marked metered; background data may incur usage charges."
        }
        if (snapshot.isVpn) {
            findings += "Android reports a VPN transport. ShieldGuard does not provide or require a VPN."
        }
        if (snapshot.isWifi) {
            findings += "Router encryption, password strength and firmware status were not inspected."
        }
        if (findings.isEmpty()) {
            findings += "No issue was identified by these limited connectivity checks."
        }
        return NetworkPostureAssessment(level, findings)
    }
}
