package com.shieldguard.app.security

import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import java.io.File
import java.security.MessageDigest

data class ApkManifestReport(
    val parsed: Boolean,
    val packageName: String? = null,
    val versionName: String? = null,
    val targetSdk: Int? = null,
    val minSdk: Int? = null,
    val debuggable: Boolean = false,
    val allowBackup: Boolean = false,
    val cleartextTrafficFlagSet: Boolean = false,
    val testOnly: Boolean = false,
    val requestedPermissions: List<String> = emptyList(),
    val signerSha256: List<String> = emptyList(),
    val permissionRisk: AppRisk? = null,
    val componentExposure: ApkComponentExposureReport? = null,
    val findings: List<String> = emptyList(),
    val error: String? = null
)

/**
 * Uses Android's package parser against a staged APK. It never installs or executes
 * the package. A successful parse is metadata inspection, not a malware verdict.
 *
 * The size check is enforced here as well as by the UI so callers cannot accidentally
 * pass an unbounded file to Android's package parser.
 */
class AndroidApkAnalyzer(
    private val packageManager: PackageManager,
    private val maxFileBytes: Long = DEFAULT_MAX_FILE_BYTES
) {
    init {
        require(maxFileBytes > 0L) { "maxFileBytes must be positive." }
    }

    fun analyze(apk: File): ApkManifestReport {
        val size = runCatching { apk.length() }.getOrDefault(-1L)
        if (!apk.isFile || !apk.canRead() || size <= 0L) {
            return ApkManifestReport(parsed = false, error = "APK file is missing, empty, or unreadable.")
        }
        if (size > maxFileBytes) {
            return ApkManifestReport(
                parsed = false,
                error = "APK exceeds the configured Android metadata inspection limit."
            )
        }

        return try {
            val signingFlag = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                PackageManager.GET_SIGNING_CERTIFICATES
            } else {
                @Suppress("DEPRECATION")
                PackageManager.GET_SIGNATURES
            }
            val flags = PackageManager.GET_PERMISSIONS or signingFlag or
                PackageManager.GET_ACTIVITIES or PackageManager.GET_SERVICES or
                PackageManager.GET_RECEIVERS or PackageManager.GET_PROVIDERS
            val info = packageManager.getPackageArchiveInfo(apk.absolutePath, flags)
                ?: return ApkManifestReport(
                    parsed = false,
                    error = "Android could not parse this APK manifest."
                )
            buildReport(info)
        } catch (_: Exception) {
            ApkManifestReport(parsed = false, error = "Android package metadata inspection failed.")
        }
    }

    private fun buildReport(info: PackageInfo): ApkManifestReport {
        val app = info.applicationInfo
            ?: return ApkManifestReport(parsed = false, error = "APK has no application metadata.")
        val debuggable = app.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0
        val allowBackup = app.flags and ApplicationInfo.FLAG_ALLOW_BACKUP != 0
        val testOnly = app.flags and ApplicationInfo.FLAG_TEST_ONLY != 0
        // PackageManager exposes this manifest attribute through the public
        // ApplicationInfo flag rather than a Kotlin property.
        val cleartextAllowed = Build.VERSION.SDK_INT >= Build.VERSION_CODES.M &&
            (app.flags and ApplicationInfo.FLAG_USES_CLEARTEXT_TRAFFIC) != 0
        val permissions = info.requestedPermissions?.toList().orEmpty().distinct().sorted()
        val signers = signerCertificates(info).map { signature ->
            MessageDigest.getInstance("SHA-256").digest(signature).joinToString("") {
                "%02X".format(it)
            }
        }.distinct().sorted()

        val componentExposure = ApkComponentExposureAnalyzer.analyze(buildList {
            info.activities.orEmpty().forEach { component ->
                add(ApkComponentDescriptor(
                    kind = ApkComponentKind.ACTIVITY,
                    exported = component.exported,
                    permissionProtected = (component.permission ?: app.permission) != null
                ))
            }
            info.services.orEmpty().forEach { component ->
                add(ApkComponentDescriptor(
                    kind = ApkComponentKind.SERVICE,
                    exported = component.exported,
                    permissionProtected = (component.permission ?: app.permission) != null
                ))
            }
            info.receivers.orEmpty().forEach { component ->
                add(ApkComponentDescriptor(
                    kind = ApkComponentKind.RECEIVER,
                    exported = component.exported,
                    permissionProtected = (component.permission ?: app.permission) != null
                ))
            }
            info.providers.orEmpty().forEach { provider ->
                // ProviderInfo exposes separate resolved read/write permission fields;
                // it has no generic "permission" property like ActivityInfo/ServiceInfo.
                add(ApkComponentDescriptor(
                    kind = ApkComponentKind.PROVIDER,
                    exported = provider.exported,
                    permissionProtected = provider.readPermission != null && provider.writePermission != null,
                    providerReadPermissionProtected = provider.readPermission != null,
                    providerWritePermissionProtected = provider.writePermission != null
                ))
            }
        })

        val findings = buildList {
            if (debuggable) add("Package is marked debuggable.")
            if (allowBackup) add("Application allows Android backup; review whether sensitive data is protected.")
            if (cleartextAllowed) add("Application manifest permits cleartext network traffic.")
            if (testOnly) add("Package is marked testOnly and is not a normal production release.")
            if (signers.isEmpty()) add("No signing certificate metadata was exposed by Android.")
            if (permissions.isEmpty()) add("No requested permissions were reported by Android.")
            AppRiskAnalyzer.analyze(permissions).indicators.forEach {
                add("Declared permission combination: $it")
            }
        }

        return ApkManifestReport(
            parsed = true,
            packageName = info.packageName,
            versionName = info.versionName,
            targetSdk = app.targetSdkVersion,
            minSdk = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) app.minSdkVersion else null,
            debuggable = debuggable,
            allowBackup = allowBackup,
            cleartextTrafficFlagSet = cleartextAllowed,
            testOnly = testOnly,
            requestedPermissions = permissions,
            signerSha256 = signers,
            permissionRisk = AppRiskAnalyzer.analyze(permissions),
            componentExposure = componentExposure,
            findings = findings
        )
    }

    @Suppress("DEPRECATION")
    private fun signerCertificates(info: PackageInfo): List<ByteArray> {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val signingInfo = info.signingInfo ?: return emptyList()
            return signingInfo.apkContentsSigners?.map { it.toByteArray() }.orEmpty()
        }
        return info.signatures?.map { it.toByteArray() }.orEmpty()
    }

    companion object {
        const val DEFAULT_MAX_FILE_BYTES = 512L * 1024L * 1024L
    }
}
