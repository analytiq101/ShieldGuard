package com.shieldguard.app.security

import android.app.AppOpsManager
import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import java.security.MessageDigest

data class InstalledApp(
    val label: String,
    val packageName: String,
    val versionName: String,
    val isSystemApp: Boolean,
    val signerSha256: String?,
    val requestedPermissions: List<String>,
    val grantedPermissions: List<String>,
    val declaredSpecialAccessPermissions: List<String>,
    val activeSpecialAccessPermissions: List<String>,
    val risk: AppRisk
)

class InstalledAppScanner(private val context: Context) {
    @Suppress("DEPRECATION")
    fun scan(): List<InstalledApp> {
        val pm = context.packageManager
        val appOps = context.getSystemService(Context.APP_OPS_SERVICE) as AppOpsManager
        val packages = if (Build.VERSION.SDK_INT >= 33) {
            pm.getInstalledPackages(
                PackageManager.PackageInfoFlags.of(
                    (PackageManager.GET_PERMISSIONS or PackageManager.GET_SIGNING_CERTIFICATES).toLong()
                )
            )
        } else {
            val flags = PackageManager.GET_PERMISSIONS or
                if (Build.VERSION.SDK_INT >= 28) PackageManager.GET_SIGNING_CERTIFICATES
                else PackageManager.GET_SIGNATURES
            pm.getInstalledPackages(flags)
        }

        return packages.mapNotNull { info ->
            val appInfo = info.applicationInfo ?: return@mapNotNull null
            val permissions = info.requestedPermissions?.toList().orEmpty()
            val permissionFlags = info.requestedPermissionsFlags ?: intArrayOf()
            val grantedPermissions = PermissionGrantClassifier.runtimeGranted(
                permissions,
                permissionFlags
            )
            val declaredSpecial = PermissionGrantClassifier.declaredSpecialAccess(permissions)
            val activeSpecial = declaredSpecial.filter { permission ->
                isSpecialAccessAllowed(appOps, permission, appInfo.uid, info.packageName)
            }
            val certificates = if (Build.VERSION.SDK_INT >= 28) {
                info.signingInfo?.apkContentsSigners?.map { it.toByteArray() }
            } else {
                info.signatures?.map { it.toByteArray() }
            }.orEmpty()
            val signer = certificates.firstOrNull()?.let(::sha256)
            InstalledApp(
                label = runCatching { pm.getApplicationLabel(appInfo).toString() }
                    .getOrDefault(info.packageName),
                packageName = info.packageName,
                versionName = info.versionName ?: "Unknown",
                isSystemApp = (appInfo.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM) != 0,
                signerSha256 = signer,
                requestedPermissions = permissions,
                grantedPermissions = grantedPermissions,
                declaredSpecialAccessPermissions = declaredSpecial,
                activeSpecialAccessPermissions = activeSpecial,
                risk = AppRiskAnalyzer.analyze(grantedPermissions, activeSpecial)
            )
        }.sortedWith(compareByDescending<InstalledApp> { it.risk.score }.thenBy { it.label.lowercase() })
    }

    private fun isSpecialAccessAllowed(
        appOps: AppOpsManager,
        permission: String,
        uid: Int,
        packageName: String
    ): Boolean {
        val operation = when (permission) {
            PermissionGrantClassifier.SYSTEM_ALERT_WINDOW ->
                AppOpsManager.OPSTR_SYSTEM_ALERT_WINDOW
            PermissionGrantClassifier.REQUEST_INSTALL_PACKAGES ->
                // Android keeps this operation string hidden from the public SDK surface.
                "android:request_install_packages"
            "android.permission.WRITE_SETTINGS" -> AppOpsManager.OPSTR_WRITE_SETTINGS
            "android.permission.PACKAGE_USAGE_STATS" -> AppOpsManager.OPSTR_GET_USAGE_STATS
            "android.permission.MANAGE_EXTERNAL_STORAGE" -> {
                if (Build.VERSION.SDK_INT < 30) return false
                "android:manage_external_storage"
            }
            else -> return false
        }
        return try {
            appOps.checkOpNoThrow(operation, uid, packageName) == AppOpsManager.MODE_ALLOWED
        } catch (_: IllegalArgumentException) {
            false
        } catch (_: SecurityException) {
            false
        }
    }

    private fun sha256(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes)
            .joinToString("") { byte -> "%02X".format(byte) }
}
