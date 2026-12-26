package com.shieldguard.app.security

import android.content.Context
import android.net.Uri
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.file.Files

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

            // ZIP and Android package metadata parsers both run in the isolated UID.
            // There is deliberately no main-process PackageManager parsing fallback.
            val isolated = IsolatedApkArchiveInspector.inspect(context, tempApk)
            return ApkInspection(
                packageName = isolated.packageName,
                versionName = isolated.versionName,
                versionCode = isolated.versionCode,
                minSdk = isolated.minSdk,
                targetSdk = isolated.targetSdk,
                permissions = isolated.permissions,
                signerSha256 = isolated.signerSha256,
                archiveSummary = isolated.archiveSummary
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

}
