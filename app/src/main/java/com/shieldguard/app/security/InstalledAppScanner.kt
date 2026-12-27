package com.shieldguard.app.security

import android.app.AppOpsManager
import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import android.view.accessibility.AccessibilityManager
import android.accessibilityservice.AccessibilityServiceInfo
import java.security.MessageDigest

data class InstalledApp(
    val label: String,
    val packageName: String,
    val versionName: String,
    val isSystemApp: Boolean,
    val signerCertificatesSha256: List<String>,
    val signerMetadataAvailable: Boolean,
    val signerHistorySha256: List<String>,
    val installingPackageName: String?,
    val initiatingPackageName: String?,
    val firstInstallTime: Long,
    val lastUpdateTime: Long,
    val requestedPermissions: List<String>,
    val permissionAssessments: List<PermissionAssessment>,
    val accessibilityServiceEnabled: Boolean?,
    val risk: AppRisk
)

class InstalledAppScanner(private val context: Context) {
    @Suppress("DEPRECATION")
    fun scan(): List<InstalledApp> {
        val pm = context.packageManager
        val packages = if (Build.VERSION.SDK_INT >= 33) {
            pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(
                (PackageManager.GET_PERMISSIONS or PackageManager.GET_SIGNING_CERTIFICATES).toLong()
            ))
        } else {
            val flags = PackageManager.GET_PERMISSIONS or
                if (Build.VERSION.SDK_INT >= 28) PackageManager.GET_SIGNING_CERTIFICATES
                else PackageManager.GET_SIGNATURES
            pm.getInstalledPackages(flags)
        }
        val appOps = context.getSystemService(Context.APP_OPS_SERVICE) as? AppOpsManager
        val accessibilityServicePackages: Set<String>? = runCatching {
            val manager = context.getSystemService(Context.ACCESSIBILITY_SERVICE) as? AccessibilityManager
                ?: return@runCatching null
            manager.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
                .mapNotNull { it.resolveInfo?.serviceInfo?.packageName }
                .toSet()
        }.getOrNull()

        // Partial inventories must fail rather than silently omit packages.
        return packages.map { info ->
            val appInfo = info.applicationInfo ?: throw IllegalStateException("Installed-app scan incomplete: Android returned no application metadata.")
            val permissions = info.requestedPermissions.orEmpty().toList()
            val permissionFlags = info.requestedPermissionsFlags
            val assessments = permissions.mapIndexedNotNull { index, permission ->
                val label = AppRiskAnalyzer.permissionLabel(permission) ?: return@mapIndexedNotNull null
                val grantState = if (AppRiskAnalyzer.isSpecialAccessPermission(permission)) {
                    querySpecialAccess(appOps, permission, appInfo.uid, info.packageName)
                } else {
                    val granted = permissionFlags?.getOrNull(index)?.let {
                        (it and PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0
                    }
                    AppRiskAnalyzer.classifyGrantState(permission, granted)
                }
                PermissionAssessment(permission, label, grantState)
            }
            val currentSigners: List<ByteArray>
            val history: List<ByteArray>
            if (Build.VERSION.SDK_INT >= 28) {
                val signingInfo = info.signingInfo
                currentSigners = signingInfo?.apkContentsSigners?.map { it.toByteArray() }.orEmpty()
                history = if (signingInfo != null && !signingInfo.hasMultipleSigners()) {
                    signingInfo.signingCertificateHistory?.map { it.toByteArray() }.orEmpty()
                } else {
                    emptyList()
                }
            } else {
                currentSigners = info.signatures?.map { it.toByteArray() }.orEmpty()
                history = emptyList()
            }
            val signerHashes = currentSigners.map(::sha256).distinct().sorted()
            val historyHashes = history.map(::sha256).distinct()
            val installSource = readInstallSource(pm, info.packageName)
            InstalledApp(
                label = runCatching { pm.getApplicationLabel(appInfo).toString() }.getOrDefault(info.packageName),
                packageName = info.packageName,
                versionName = info.versionName ?: "Unknown",
                isSystemApp = (appInfo.flags and (android.content.pm.ApplicationInfo.FLAG_SYSTEM or android.content.pm.ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0,
                signerCertificatesSha256 = signerHashes,
                signerMetadataAvailable = signerHashes.isNotEmpty(),
                signerHistorySha256 = historyHashes,
                installingPackageName = installSource.first,
                initiatingPackageName = installSource.second,
                firstInstallTime = info.firstInstallTime,
                lastUpdateTime = info.lastUpdateTime,
                requestedPermissions = permissions,
                permissionAssessments = assessments,
                accessibilityServiceEnabled = accessibilityServicePackages?.contains(info.packageName),
                risk = AppRiskAnalyzer.analyzeAssessments(
                    assessments,
                    accessibilityServicePackages?.contains(info.packageName)
                )
            )
        }.sortedWith(compareByDescending<InstalledApp> { it.risk.score }.thenBy { it.label.lowercase() })
    }

    @Suppress("DEPRECATION")
    private fun readInstallSource(pm: PackageManager, packageName: String): Pair<String?, String?> {
        return if (Build.VERSION.SDK_INT >= 30) {
            runCatching {
                val source = pm.getInstallSourceInfo(packageName)
                source.installingPackageName to source.initiatingPackageName
            }.getOrDefault(null to null)
        } else {
            runCatching { pm.getInstallerPackageName(packageName) to null }
                .getOrDefault(null to null)
        }
    }

    @Suppress("DEPRECATION")
    private fun querySpecialAccess(
        appOps: AppOpsManager?, permission: String, uid: Int, packageName: String
    ): PermissionGrantState {
        val manager = appOps ?: return PermissionGrantState.SPECIAL_ACCESS_UNKNOWN
        val operation = when (permission) {
            "android.permission.SYSTEM_ALERT_WINDOW" -> AppOpsManager.OPSTR_SYSTEM_ALERT_WINDOW
            "android.permission.REQUEST_INSTALL_PACKAGES" -> "android:request_install_packages"
            "android.permission.MANAGE_EXTERNAL_STORAGE" ->
                if (Build.VERSION.SDK_INT >= 30) "android:manage_external_storage"
                else return PermissionGrantState.SPECIAL_ACCESS_UNKNOWN
            else -> return PermissionGrantState.SPECIAL_ACCESS_UNKNOWN
        }
        val mode = runCatching { manager.checkOpNoThrow(operation, uid, packageName) }.getOrNull()
            ?: return PermissionGrantState.SPECIAL_ACCESS_UNKNOWN
        return when (mode) {
            AppOpsManager.MODE_ALLOWED, AppOpsManager.MODE_FOREGROUND ->
                PermissionGrantState.SPECIAL_ACCESS_ALLOWED
            AppOpsManager.MODE_IGNORED, AppOpsManager.MODE_ERRORED ->
                PermissionGrantState.SPECIAL_ACCESS_NOT_ALLOWED
            else -> PermissionGrantState.SPECIAL_ACCESS_UNKNOWN
        }
    }

    private fun sha256(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes)
            .joinToString("") { byte -> "%02X".format(byte) }
}
