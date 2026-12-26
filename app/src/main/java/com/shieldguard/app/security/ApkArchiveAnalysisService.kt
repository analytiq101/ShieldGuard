package com.shieldguard.app.security

import android.app.Service
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder
import android.os.Message
import android.os.Messenger
import android.os.ParcelFileDescriptor
import android.os.RemoteException
import android.system.Os
import java.io.IOException
import java.util.concurrent.atomic.AtomicBoolean

/** Isolated, permissionless process. It receives only a read-only file descriptor over Binder. */
class ApkArchiveAnalysisService : Service() {
    private lateinit var worker: HandlerThread
    private lateinit var messenger: Messenger

    override fun onCreate() {
        super.onCreate()
        worker = HandlerThread("shieldguard-apk-parser").apply { start() }
        messenger = Messenger(Handler(worker.looper) { message ->
            if (message.what != MSG_ANALYZE) return@Handler false
            val replyTo = message.replyTo
            @Suppress("DEPRECATION")
            val descriptor = message.data.getParcelable<ParcelFileDescriptor>(KEY_DESCRIPTOR)
            val sent = AtomicBoolean(false)
            fun reply(block: Bundle.() -> Unit) {
                if (!sent.compareAndSet(false, true)) return
                val response = Message.obtain(null, MSG_RESULT)
                response.data = Bundle().apply(block)
                try { replyTo?.send(response) } catch (_: RemoteException) { }
            }
            if (descriptor == null || replyTo == null) {
                reply { putBoolean(KEY_SUCCESS, false); putString(KEY_ERROR, "Parser request was incomplete.") }
                descriptor?.close()
                return@Handler true
            }
            try {
                val (summary, packageInfo) = descriptor.use { fd ->
                    val archive = ApkArchiveParser.inspect(ParcelFileDescriptorReader(fd))
                    archive to readPackageMetadata(fd)
                }
                reply {
                    putBoolean(KEY_SUCCESS, true)
                    putInt(KEY_ENTRY_COUNT, summary.entryCount)
                    putInt(KEY_DEX_COUNT, summary.dexFileCount)
                    putInt(KEY_NATIVE_COUNT, summary.nativeLibraryCount)
                    putLong(KEY_TOTAL_BYTES, summary.totalUncompressedBytes)
                    putInt(KEY_MANIFEST_BYTES, summary.manifestBytes)
                    putLong(KEY_DEX_BYTES, summary.dexBytes)
                    putLong(KEY_NATIVE_BYTES, summary.nativeLibraryBytes)
                    putString(KEY_PACKAGE_NAME, packageInfo.packageName)
                    putString(KEY_VERSION_NAME, packageInfo.versionName)
                    putLong(KEY_VERSION_CODE, packageInfo.versionCode)
                    putInt(KEY_MIN_SDK, packageInfo.minSdk)
                    putInt(KEY_TARGET_SDK, packageInfo.targetSdk)
                    putStringArray(KEY_PERMISSIONS, packageInfo.permissions.toTypedArray())
                    packageInfo.signerSha256?.let { putString(KEY_SIGNER_SHA256, it) }
                }
            } catch (failure: Exception) {
                reply {
                    putBoolean(KEY_SUCCESS, false)
                    putString(KEY_ERROR, failure.message ?: "APK archive preflight failed.")
                }
                try { descriptor.close() } catch (_: IOException) { }
            }
            true
        })
    }

    @Suppress("DEPRECATION")
    private fun readPackageMetadata(descriptor: ParcelFileDescriptor): PackageMetadata {
        val path = "/proc/self/fd/" + descriptor.fd
        val flags = PackageManager.GET_PERMISSIONS or
            if (Build.VERSION.SDK_INT >= 28) PackageManager.GET_SIGNING_CERTIFICATES
            else PackageManager.GET_SIGNATURES
        val info = if (Build.VERSION.SDK_INT >= 33) {
            packageManager.getPackageArchiveInfo(path, PackageManager.PackageInfoFlags.of(flags.toLong()))
        } else {
            packageManager.getPackageArchiveInfo(path, flags)
        } ?: throw IOException("Android could not read this APK's package metadata.")
        val appInfo = info.applicationInfo ?: throw IOException("APK application metadata is missing.")
        val packageName = info.packageName
        val versionName = info.versionName ?: "Unknown"
        require(packageName.isNotBlank() && packageName.length <= 512 && versionName.length <= 512) {
            "APK package metadata exceeds the supported transfer limits."
        }
        val permissions = info.requestedPermissions.orEmpty().distinct().sorted()
        require(permissions.size <= 512 && permissions.all { it.length in 1..512 }) {
            "APK declares too many or oversized permissions for safe metadata transfer."
        }
        val certificates = if (Build.VERSION.SDK_INT >= 28) {
            info.signingInfo?.apkContentsSigners?.map { it.toByteArray() }
        } else {
            info.signatures?.map { it.toByteArray() }
        }.orEmpty()
        val versionCode = if (Build.VERSION.SDK_INT >= 28) info.longVersionCode else info.versionCode.toLong()
        return PackageMetadata(packageName, versionName, versionCode,
            appInfo.minSdkVersion, appInfo.targetSdkVersion, permissions,
            SignerFingerprint.fromCertificates(certificates))
    }

    private data class PackageMetadata(
        val packageName: String, val versionName: String, val versionCode: Long,
        val minSdk: Int, val targetSdk: Int, val permissions: List<String>, val signerSha256: String?
    )

    override fun onBind(intent: Intent?): IBinder = messenger.binder

    override fun onDestroy() {
        worker.quitSafely()
        super.onDestroy()
    }

    private class ParcelFileDescriptorReader(
        private val descriptor: ParcelFileDescriptor
    ) : RandomAccessReader {
        override val size: Long = descriptor.statSize

        override fun readAt(offset: Long, length: Int): ByteArray {
            if (offset < 0L || length < 0 || offset > size - length) {
                throw IOException("APK parser attempted to read outside the supplied file.")
            }
            val result = ByteArray(length)
            var read = 0
            while (read < length) {
                val count = try {
                    Os.pread(descriptor.fileDescriptor, result, read, length - read, offset + read)
                } catch (failure: Exception) {
                    throw IOException("Unable to read the APK file descriptor.", failure)
                }
                if (count <= 0) throw IOException("APK file ended during a bounded read.")
                read += count
            }
            return result
        }
    }

    companion object {
        const val MSG_ANALYZE = 1
        const val MSG_RESULT = 2
        const val KEY_DESCRIPTOR = "apk_fd"
        const val KEY_SUCCESS = "success"
        const val KEY_ERROR = "error"
        const val KEY_ENTRY_COUNT = "entry_count"
        const val KEY_DEX_COUNT = "dex_count"
        const val KEY_NATIVE_COUNT = "native_count"
        const val KEY_TOTAL_BYTES = "total_bytes"
        const val KEY_MANIFEST_BYTES = "manifest_bytes"
        const val KEY_DEX_BYTES = "dex_bytes"
        const val KEY_NATIVE_BYTES = "native_bytes"
        const val KEY_PACKAGE_NAME = "package_name"
        const val KEY_VERSION_NAME = "version_name"
        const val KEY_VERSION_CODE = "version_code"
        const val KEY_MIN_SDK = "min_sdk"
        const val KEY_TARGET_SDK = "target_sdk"
        const val KEY_PERMISSIONS = "permissions"
        const val KEY_SIGNER_SHA256 = "signer_sha256"
    }
}
