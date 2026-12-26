package com.shieldguard.app.security

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject

data class AppSnapshotRecord(
    val packageName: String,
    val versionName: String,
    val signerSha256: String?,
    val requestedPermissions: Set<String>,
    val grantedPermissions: Set<String>,
    val activeSpecialAccess: Set<String>,
    /** Null only for baselines written before version-code tracking was introduced. */
    val versionCode: Long? = null
)

data class AppSnapshotChange(val packageName: String, val changes: List<String>)

data class AppSnapshotDiff(
    val baselineEstablished: Boolean,
    val changedApps: List<AppSnapshotChange>,
    val newlyInstalledCount: Int,
    val removedCount: Int,
    val snapshotSaved: Boolean
)

/** Strict decoder: an existing but invalid baseline must never be mistaken for a first scan. */
internal object AppSnapshotCodec {
    const val MAX_APP_RECORDS = 10_000
    const val MAX_PERMISSIONS_PER_APP = 512
    const val MAX_FIELD_LENGTH = 255
    const val MAX_SNAPSHOT_BYTES = 4 * 1024 * 1024

    fun validateRecord(record: AppSnapshotRecord) {
        require(record.packageName.isNotBlank() && record.packageName.length <= MAX_FIELD_LENGTH) {
            "App security snapshot contains an invalid package name."
        }
        require(record.versionName.length <= MAX_FIELD_LENGTH) {
            "App security snapshot contains an oversized version name."
        }
        require(record.signerSha256 == null || record.signerSha256.matches(Regex("[0-9A-Fa-f]{64}"))) {
            "App security snapshot contains an invalid signer fingerprint."
        }
        require(record.versionCode == null || record.versionCode >= 0L) {
            "App security snapshot contains an invalid version code."
        }
        listOf(record.requestedPermissions, record.grantedPermissions, record.activeSpecialAccess).forEach { permissions ->
            require(permissions.size <= MAX_PERMISSIONS_PER_APP) {
                "App security snapshot contains too many permission entries."
            }
            require(permissions.all { it.isNotBlank() && it.length <= MAX_FIELD_LENGTH }) {
                "App security snapshot contains an invalid or oversized permission entry."
            }
        }
    }

    fun decode(raw: String): Map<String, AppSnapshotRecord> {
        require(raw.toByteArray(Charsets.UTF_8).size <= MAX_SNAPSHOT_BYTES) {
            "Stored app security snapshot exceeds the supported size limit."
        }
        val array = JSONArray(raw)
        require(array.length() <= MAX_APP_RECORDS) {
            "Stored app security snapshot exceeds the supported app count."
        }
        val result = LinkedHashMap<String, AppSnapshotRecord>(array.length())
        for (index in 0 until array.length()) {
            val item = array.getJSONObject(index)
            val packageName = item.requiredString("package")
            val versionName = item.requiredString("version")
            val signer = item.requiredString("signer").takeIf { it.isNotBlank() }
            require(packageName.isNotBlank() && packageName.length <= MAX_FIELD_LENGTH)
            require(versionName.length <= MAX_FIELD_LENGTH)
            require(signer == null || signer.matches(Regex("[0-9A-Fa-f]{64}"))) {
                "Stored app security snapshot contains an invalid signer fingerprint."
            }
            val versionCode = if (item.has("versionCode")) {
                val rawVersionCode = item.get("versionCode")
                require(rawVersionCode is Number) {
                    "Stored app security snapshot versionCode must be a non-negative integer."
                }
                rawVersionCode.toString().toLongOrNull()?.also { require(it >= 0L) }
                    ?: throw IllegalArgumentException(
                        "Stored app security snapshot versionCode must be a non-negative integer."
                    )
            } else {
                null
            }
            val snapshot = AppSnapshotRecord(
                packageName,
                versionName,
                signer,
                item.stringSet("requested"),
                item.stringSet("granted"),
                item.stringSet("special"),
                versionCode
            )
            validateRecord(snapshot)
            require(result.put(packageName, snapshot) == null) {
                "Stored app security snapshot contains duplicate package records."
            }
        }
        return result
    }

    private fun JSONObject.requiredString(key: String): String {
        val value = get(key)
        require(value is String) { "Stored app security snapshot field '$key' must be a string." }
        return value
    }

    private fun JSONObject.stringSet(key: String): Set<String> {
        val array = getJSONArray(key)
        require(array.length() <= MAX_PERMISSIONS_PER_APP) {
            "Stored app security snapshot contains too many permission entries."
        }
        return buildSet {
            for (index in 0 until array.length()) {
                val rawValue = array.get(index)
                require(rawValue is String) {
                    "Stored app security snapshot permission entries must be strings."
                }
                require(rawValue.isNotBlank() && rawValue.length <= MAX_FIELD_LENGTH) {
                    "Stored app security snapshot contains an invalid permission entry."
                }
                require(add(rawValue)) {
                    "Stored app security snapshot contains duplicate permission entries."
                }
            }
        }
    }
}

object AppSnapshotChangeDetector {
    fun compare(
        previous: Map<String, AppSnapshotRecord>?,
        current: Map<String, AppSnapshotRecord>
    ): AppSnapshotDiff {
        val changes = mutableListOf<AppSnapshotChange>()
        if (previous != null) {
            current.forEach { (packageName, now) ->
                val before = previous[packageName] ?: return@forEach
                val reasons = mutableListOf<String>()
                if (before.versionName != now.versionName) {
                    reasons += "App version changed (${before.versionName} → ${now.versionName})."
                }
                if (before.versionCode != null && now.versionCode != null &&
                    before.versionCode != now.versionCode) {
                    reasons += "App version code changed (${before.versionCode} → ${now.versionCode})."
                }
                if (before.signerSha256 != null && now.signerSha256 == null) {
                    reasons += "Current signing-certificate fingerprint is unavailable; app identity could not be verified."
                } else if (before.signerSha256 != null && now.signerSha256 != null &&
                    !before.signerSha256.equals(now.signerSha256, ignoreCase = true)) {
                    reasons += "Signing-certificate fingerprint changed; verify the app before trusting it."
                }
                val addedRequests = now.requestedPermissions - before.requestedPermissions
                if (addedRequests.isNotEmpty()) {
                    reasons += "Newly requested permissions: ${addedRequests.sorted().joinToString(", ")}."
                }
                val addedGrants = now.grantedPermissions - before.grantedPermissions
                if (addedGrants.isNotEmpty()) {
                    reasons += "Newly granted runtime permissions: ${addedGrants.sorted().joinToString(", ")}."
                }
                val addedSpecial = now.activeSpecialAccess - before.activeSpecialAccess
                if (addedSpecial.isNotEmpty()) {
                    reasons += "Newly active special access: ${addedSpecial.sorted().joinToString(", ")}."
                }
                if (reasons.isNotEmpty()) changes += AppSnapshotChange(packageName, reasons)
            }
        }
        return AppSnapshotDiff(
            baselineEstablished = previous != null,
            changedApps = changes.sortedBy { it.packageName },
            newlyInstalledCount = if (previous == null) 0 else (current.keys - previous.keys).size,
            removedCount = if (previous == null) 0 else (previous.keys - current.keys).size,
            snapshotSaved = false
        )
    }
}

/** Compares privacy-minimal app security metadata across explicit scans. */
class AppSnapshotMonitor(context: Context) {
    private val preferences = context.applicationContext.getSharedPreferences(
        "shieldguard_app_security_snapshot_v1",
        Context.MODE_PRIVATE
    )

    fun compareAndStore(apps: List<InstalledApp>): AppSnapshotDiff {
        require(apps.size <= AppSnapshotCodec.MAX_APP_RECORDS) {
            "Installed-app snapshot exceeds the supported app count."
        }
        val current = apps.associate { app ->
            val record = AppSnapshotRecord(
                app.packageName,
                app.versionName,
                app.signerSha256,
                app.requestedPermissions.toSet(),
                app.grantedPermissions.toSet(),
                app.activeSpecialAccessPermissions.toSet(),
                app.versionCode
            )
            AppSnapshotCodec.validateRecord(record)
            app.packageName to record
        }
        val diff = AppSnapshotChangeDetector.compare(readPrevious(), current)
        val saved = writeCurrent(current)
        return diff.copy(snapshotSaved = saved)
    }

    private fun readPrevious(): Map<String, AppSnapshotRecord>? {
        val raw = preferences.getString(KEY_SNAPSHOT, null) ?: return null
        return try {
            AppSnapshotCodec.decode(raw)
        } catch (error: Exception) {
            throw IllegalStateException(
                "Saved app security baseline is invalid. It was preserved; clear app data only if you intentionally want to reset it.",
                error
            )
        }
    }

    private fun writeCurrent(current: Map<String, AppSnapshotRecord>): Boolean {
        val array = JSONArray()
        current.toSortedMap().values.forEach { snapshot ->
            array.put(
                JSONObject()
                    .put("package", snapshot.packageName)
                    .put("version", snapshot.versionName)
                    .put("versionCode", snapshot.versionCode)
                    .put("signer", snapshot.signerSha256 ?: "")
                    .put("requested", snapshot.requestedPermissions.sorted().toJsonArray())
                    .put("granted", snapshot.grantedPermissions.sorted().toJsonArray())
                    .put("special", snapshot.activeSpecialAccess.sorted().toJsonArray())
            )
        }
        val serialized = array.toString()
        if (serialized.toByteArray(Charsets.UTF_8).size > AppSnapshotCodec.MAX_SNAPSHOT_BYTES) return false
        return preferences.edit().putString(KEY_SNAPSHOT, serialized).commit()
    }

    private fun List<String>.toJsonArray(): JSONArray = JSONArray().also { array ->
        forEach(array::put)
    }

    private companion object {
        const val KEY_SNAPSHOT = "snapshot"
    }
}
