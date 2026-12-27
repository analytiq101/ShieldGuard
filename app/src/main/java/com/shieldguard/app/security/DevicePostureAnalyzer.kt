package com.shieldguard.app.security

import android.app.admin.DevicePolicyManager
import android.content.Context
import android.provider.Settings
import android.app.KeyguardManager
import android.os.Build

data class DevicePostureReport(
    val screenLockLabel: String,
    val encryptionLabel: String,
    val adbLabel: String,
    val developerOptionsLabel: String,
    val buildLabel: String,
    val findings: List<String>
)

object DevicePostureAnalyzer {
    fun inspect(context: Context): DevicePostureReport {
        val keyguard = context.getSystemService(KeyguardManager::class.java)
        val secureLock = runCatching { keyguard?.isDeviceSecure }.getOrNull()
        val adb = readGlobalSetting(context, Settings.Global.ADB_ENABLED)
        val developerOptions = readGlobalSetting(context, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED)
        val encryption = runCatching {
            context.getSystemService(DevicePolicyManager::class.java)?.storageEncryptionStatus
        }.getOrNull()
        val tags = Build.TAGS.orEmpty()

        return evaluate(secureLock, encryption, adb, developerOptions, tags)
    }

    internal fun evaluate(
        secureLock: Boolean?,
        encryption: Int?,
        adb: Int?,
        developerOptions: Int?,
        tags: String
    ): DevicePostureReport {
            val screenLabel = when (secureLock) {
                true -> "Secure lock configured"
                false -> "No secure screen lock detected"
                null -> "Status unavailable"
            }
            val encryptionLabel = when (encryption) {
                DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE,
                DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE_PER_USER -> "Active"
                DevicePolicyManager.ENCRYPTION_STATUS_INACTIVE -> "Inactive"
                DevicePolicyManager.ENCRYPTION_STATUS_UNSUPPORTED -> "Unsupported"
                DevicePolicyManager.ENCRYPTION_STATUS_ACTIVATING -> "Activating"
                else -> "Unknown or unavailable"
            }
            val adbLabel = when (adb) {
                1 -> "Enabled"
                0 -> "Disabled"
                else -> "Unavailable"
            }
            val devLabel = when (developerOptions) {
                1 -> "Enabled"
                0 -> "Disabled"
                else -> "Unavailable"
            }
            val buildLabel = if (tags.split(',').any { it.trim() == "test-keys" }) {
                "Test signing keys detected"
            } else if (tags.isBlank()) {
                "Build tags unavailable"
            } else {
                "No test-keys tag detected"
            }
    
            val findings = buildList {
                when (secureLock) {
                    true -> Unit
                    false -> add("No secure screen lock is configured. Set a PIN, password, or supported biometric-backed lock in Android Settings.")
                    null -> add("Screen-lock status could not be read.")
                }
                when (encryption) {
                    DevicePolicyManager.ENCRYPTION_STATUS_INACTIVE ->
                        add("Android reports device encryption inactive; review device security settings.")
                    DevicePolicyManager.ENCRYPTION_STATUS_UNSUPPORTED ->
                        add("Android reports device encryption unsupported.")
                    DevicePolicyManager.ENCRYPTION_STATUS_ACTIVATING ->
                        add("Device encryption is activating; recheck after it completes.")
                    DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE,
                    DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE_PER_USER -> Unit
                    else -> add("Encryption status is unavailable or unknown; no conclusion can be drawn.")
                }
                if (adb == 1) add("USB debugging is enabled. Disable it when not needed and avoid authorizing untrusted computers.")
                if (developerOptions == 1) add("Developer options are enabled. This is not malware, but review debugging settings.")
                if (tags.split(',').any { it.trim() == "test-keys" }) {
                    add("The OS build is tagged with test-keys. This can occur on custom or development builds and is not by itself proof of compromise.")
                }
            }
    
            return DevicePostureReport(
                screenLockLabel = screenLabel,
                encryptionLabel = encryptionLabel,
                adbLabel = adbLabel,
                developerOptionsLabel = devLabel,
                buildLabel = buildLabel,
                findings = findings
            )
        }

    private fun readGlobalSetting(context: Context, name: String): Int? =
        runCatching { Settings.Global.getInt(context.contentResolver, name) }.getOrNull()
}
