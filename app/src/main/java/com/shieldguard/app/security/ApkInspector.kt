package com.shieldguard.app.security

import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.file.Files
import java.security.MessageDigest

data class ApkInspection(
    val packageName: String,
    val versionName: String,
    val versionCode: Long,
    val minSdk: Int,
    val targetSdk: Int,
    val permissions: List<String>,
    val signerSha256: String?,
    val archiveSummary: ApkArchiveSummary
)

class ApkInspector(private val context: Context) {
    companion object {
        private const val MAX_APK_BYTES = 200L * 1024L * 1024L
    }

    fun inspect(uri: Uri): ApkInspection {
        val tempApk = LocalDataManager.createInspectionTempFile(context.cacheDir)
        var inspectionFailure: Throwable? = null
        try {
            var copied = 0L
            context.contentResolver.openInputStream(uri)?.use { input ->
                FileOutputStream(tempApk).use { output ->
                    val buffer = ByteArray(64 * 1024)
                    while (true) {
                        val count = input.read(buffer)
                        if (count < 0) break
                        if (count.toLong() > MAX_APK_BYTES - copied) {
                            throw IllegalArgumentException("APK exceeds the 200 MB inspection limit.")
                        }
                        copied += count
                        output.write(buffer, 0, count)
                    }
                }
            } ?: throw IllegalArgumentException("The selected document could not be opened.")
            require(copied > 0L) { "The selected APK is empty." }

            // Hostile ZIP parsing is performed in a separate isolated UID with a read-only FD.
            val archiveSummary = IsolatedApkArchiveInspector.inspect(context, tempApk)
            val info = readPackageInfo(tempApk.absolutePath)
                ?: throw IllegalArgumentException("Android could not read this APK. It may be invalid or damaged.")
            val appInfo = info.applicationInfo
                ?: throw IllegalArgumentException("APK application metadata is missing.")
            val permissions = info.requestedPermissions.orEmpty().distinct().sorted()
            val signerBytes = if (Build.VERSION.SDK_INT >= 28) {
                info.signingInfo?.apkContentsSigners?.firstOrNull()?.toByteArray()
            } else {
                @Suppress("DEPRECATION")
                info.signatures?.firstOrNull()?.toByteArray()
            }
            @Suppress("DEPRECATION")
            val versionCode = if (Build.VERSION.SDK_INT >= 28) info.longVersionCode else info.versionCode.toLong()

            return ApkInspection(
                packageName = info.packageName,
                versionName = info.versionName ?: "Unknown",
                versionCode = versionCode,
                minSdk = appInfo.minSdkVersion,
                targetSdk = appInfo.targetSdkVersion,
                permissions = permissions,
                signerSha256 = signerBytes?.let { bytes ->
                    MessageDigest.getInstance("SHA-256").digest(bytes)
                        .joinToString("") { b -> "%02X".format(b) }
                },
                archiveSummary = archiveSummary
            )
        } catch (failure: Throwable) {
            inspectionFailure = failure
            throw failure
        } finally {
            try {
                Files.deleteIfExists(tempApk.toPath())
            } catch (cleanupFailure: Exception) {
                val priorFailure = inspectionFailure
                if (priorFailure != null) {
                    priorFailure.addSuppressed(cleanupFailure)
                } else {
                    throw IOException("Unable to delete the temporary APK inspection file.", cleanupFailure)
                }
            }
        }
    }

    @Suppress("DEPRECATION")
    private fun readPackageInfo(path: String): PackageInfo? {
        val flags = PackageManager.GET_PERMISSIONS or
            if (Build.VERSION.SDK_INT >= 28) PackageManager.GET_SIGNING_CERTIFICATES
            else PackageManager.GET_SIGNATURES
        return if (Build.VERSION.SDK_INT >= 33) {
            context.packageManager.getPackageArchiveInfo(
                path,
                PackageManager.PackageInfoFlags.of(flags.toLong())
            )
        } else {
            context.packageManager.getPackageArchiveInfo(path, flags)
        }
    }
}
