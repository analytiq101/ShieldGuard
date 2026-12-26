package com.shieldguard.app.security

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.Message
import android.os.Messenger
import android.os.ParcelFileDescriptor
import android.os.RemoteException
import java.io.File
import java.io.IOException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

internal data class IsolatedApkInspection(
    val packageName: String,
    val versionName: String,
    val versionCode: Long,
    val minSdk: Int,
    val targetSdk: Int,
    val permissions: List<String>,
    val signerSha256: String?,
    val archiveSummary: ApkArchiveSummary
)

/** Synchronous IO-thread client for isolated APK archive and package metadata parsing. */
internal object IsolatedApkArchiveInspector {
    private const val TIMEOUT_SECONDS = 25L

    fun inspect(context: Context, apk: File): IsolatedApkInspection {
        val appContext = context.applicationContext
        val descriptor = ParcelFileDescriptor.open(apk, ParcelFileDescriptor.MODE_READ_ONLY)
        val completed = AtomicBoolean(false)
        val latch = CountDownLatch(1)
        val result = AtomicReference<IsolatedApkInspection?>()
        val failure = AtomicReference<String?>()

        fun completeError(message: String) {
            if (completed.compareAndSet(false, true)) {
                failure.set(message)
                latch.countDown()
            }
        }

        val replyHandler = Handler(Looper.getMainLooper()) { message ->
            if (message.what != ApkArchiveAnalysisService.MSG_RESULT) return@Handler false
            if (completed.compareAndSet(false, true)) {
                val data = message.data
                if (data.getBoolean(ApkArchiveAnalysisService.KEY_SUCCESS)) {
                    val packageName = data.getString(ApkArchiveAnalysisService.KEY_PACKAGE_NAME)
                    val versionName = data.getString(ApkArchiveAnalysisService.KEY_VERSION_NAME)
                    val permissions = data.getStringArray(ApkArchiveAnalysisService.KEY_PERMISSIONS)
                    if (packageName.isNullOrBlank() || versionName == null || permissions == null ||
                        permissions.size > 512 || permissions.any { it.length > 512 }) {
                        failure.set("Isolated APK parser returned incomplete or oversized package metadata.")
                    } else {
                        result.set(
                            IsolatedApkInspection(
                                packageName = packageName,
                                versionName = versionName,
                                versionCode = data.getLong(ApkArchiveAnalysisService.KEY_VERSION_CODE),
                                minSdk = data.getInt(ApkArchiveAnalysisService.KEY_MIN_SDK),
                                targetSdk = data.getInt(ApkArchiveAnalysisService.KEY_TARGET_SDK),
                                permissions = permissions.toList(),
                                signerSha256 = data.getString(ApkArchiveAnalysisService.KEY_SIGNER_SHA256),
                                archiveSummary = ApkArchiveSummary(
                                    entryCount = data.getInt(ApkArchiveAnalysisService.KEY_ENTRY_COUNT),
                                    dexFileCount = data.getInt(ApkArchiveAnalysisService.KEY_DEX_COUNT),
                                    nativeLibraryCount = data.getInt(ApkArchiveAnalysisService.KEY_NATIVE_COUNT),
                                    totalUncompressedBytes = data.getLong(ApkArchiveAnalysisService.KEY_TOTAL_BYTES),
                                    manifestBytes = data.getInt(ApkArchiveAnalysisService.KEY_MANIFEST_BYTES),
                                    dexBytes = data.getLong(ApkArchiveAnalysisService.KEY_DEX_BYTES),
                                    nativeLibraryBytes = data.getLong(ApkArchiveAnalysisService.KEY_NATIVE_BYTES)
                                )
                            )
                        )
                    })
                } else {
                    failure.set(data.getString(ApkArchiveAnalysisService.KEY_ERROR) ?: "APK archive preflight failed.")
                }
                latch.countDown()
            }
            true
        }
        val replyMessenger = Messenger(replyHandler)
        var bound = false
        val connection = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName?, binder: android.os.IBinder?) {
                if (completed.get() || binder == null) {
                    completeError("Isolated APK parser service did not connect.")
                    return
                }
                val request = Message.obtain(null, ApkArchiveAnalysisService.MSG_ANALYZE)
                request.data = Bundle().apply { putParcelable(ApkArchiveAnalysisService.KEY_DESCRIPTOR, descriptor) }
                request.replyTo = replyMessenger
                try {
                    Messenger(binder).send(request)
                } catch (_: RemoteException) {
                    completeError("Isolated APK parser process could not accept the file.")
                }
            }

            override fun onServiceDisconnected(name: ComponentName?) {
                completeError("Isolated APK parser process stopped unexpectedly.")
            }

            override fun onBindingDied(name: ComponentName?) {
                completeError("Isolated APK parser binding was terminated.")
            }

            override fun onNullBinding(name: ComponentName?) {
                completeError("Android did not provide the isolated APK parser service.")
            }
        }

        try {
            bound = appContext.bindService(
                Intent(appContext, ApkArchiveAnalysisService::class.java),
                connection,
                Context.BIND_AUTO_CREATE
            )
            if (!bound) throw IOException("Unable to start the isolated APK parser.")
            if (!latch.await(TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
                completeError("APK archive preflight timed out. The selected file was not inspected.")
            }
            return result.get() ?: throw IOException(failure.get() ?: "APK archive preflight failed.")
        } finally {
            if (bound) {
                try {
                    appContext.unbindService(connection)
                } catch (_: IllegalArgumentException) {
                    // The framework may already have removed a failed binding.
                }
            }
            descriptor.close()
        }
    }
}
