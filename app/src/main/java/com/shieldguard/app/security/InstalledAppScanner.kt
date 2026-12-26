package com.shieldguard.app.security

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
    val permissionAssessments: List<PermissionAssessment>,
    val risk: AppRisk
)

class InstalledAppScanner(private val context: Context) {
    @Suppress("DEPRECATION")
    fun scan(): List<InstalledApp> {
        val pm = context.packageManager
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
            val permissions = info.requestedPermissions.orEmpty().toList()
            val permissionFlags = info.requestedPermissionsFlags
            val assessments = permissions.mapIndexedNotNull { index, permission ->
                val label = AppRiskAnalyzer.permissionLabel(permission)
                    ?: return@mapIndexedNotNull null
                val isGranted = permissionFlags?.getOrNull(index)?.let {
                    (it and PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0
                }
                PermissionAssessment(
                    permission = permission,
                    label = label,
                    grantState = AppRiskAnalyzer.classifyGrantState(permission, isGranted)
                )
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
                permissionAssessments = assessments,
                risk = AppRiskAnalyzer.analyzeAssessments(assessments)
            )
        }.sortedWith(compareByDescending<InstalledApp> { it.risk.score }.thenBy { it.label.lowercase() })
    }

    private fun sha256(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes)
            .joinToString("") { byte -> "%02X".format(byte) }
}
