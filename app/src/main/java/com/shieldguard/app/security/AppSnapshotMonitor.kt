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
    val activeSpecialAccess: Set<String>
)

data class AppSnapshotChange(val packageName: String, val changes: List<String>)

data class AppSnapshotDiff(
    val baselineEstablished: Boolean,
    val changedApps: List<AppSnapshotChange>,
    val newlyInstalledCount: Int,
    val removedCount: Int,
    val snapshotSaved: Boolean
)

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
        require(apps.size <= MAX_APP_RECORDS) { "Installed-app snapshot exceeds the supported app count." }
        val current = apps.associate { app ->
            require(app.packageName.isNotBlank() && app.packageName.length <= MAX_FIELD_LENGTH)
            require(app.versionName.length <= MAX_FIELD_LENGTH)
            require(app.requestedPermissions.size <= MAX_PERMISSIONS_PER_APP &&
                app.grantedPermissions.size <= MAX_PERMISSIONS_PER_APP &&
                app.activeSpecialAccessPermissions.size <= MAX_PERMISSIONS_PER_APP)
            app.packageName to AppSnapshotRecord(
                app.packageName,
                app.versionName,
                app.signerSha256,
                app.requestedPermissions.toSet(),
                app.grantedPermissions.toSet(),
                app.activeSpecialAccessPermissions.toSet()
            )
        }
        val diff = AppSnapshotChangeDetector.compare(readPrevious(), current)
        val saved = writeCurrent(current)
        return diff.copy(snapshotSaved = saved)
    }

    private fun readPrevious(): Map<String, AppSnapshotRecord>? {
        val raw = preferences.getString(KEY_SNAPSHOT, null) ?: return null
        if (raw.length > MAX_SNAPSHOT_BYTES) return null
        return try {
            val array = JSONArray(raw)
            require(array.length() <= MAX_APP_RECORDS)
            val result = LinkedHashMap<String, AppSnapshotRecord>(array.length())
            for (index in 0 until array.length()) {
                val item = array.getJSONObject(index)
                val packageName = item.getString("package")
                require(packageName.isNotBlank() && packageName.length <= MAX_FIELD_LENGTH)
                val versionName = item.optString("version", "Unknown")
                val signer = item.optString("signer").takeIf { it.isNotBlank() }
                require(versionName.length <= MAX_FIELD_LENGTH && (signer == null || signer.length <= 128))
                val snapshot = AppSnapshotRecord(
                    packageName,
                    versionName,
                    signer,
                    item.stringSet("requested"),
                    item.stringSet("granted"),
                    item.stringSet("special")
                )
                require(result.put(packageName, snapshot) == null)
            }
            result
        } catch (_: Exception) {
            null
        }
    }

    private fun writeCurrent(current: Map<String, AppSnapshotRecord>): Boolean {
        val array = JSONArray()
        current.toSortedMap().values.forEach { snapshot ->
            array.put(
                JSONObject()
                    .put("package", snapshot.packageName)
                    .put("version", snapshot.versionName)
                    .put("signer", snapshot.signerSha256 ?: "")
                    .put("requested", snapshot.requestedPermissions.sorted().toJsonArray())
                    .put("granted", snapshot.grantedPermissions.sorted().toJsonArray())
                    .put("special", snapshot.activeSpecialAccess.sorted().toJsonArray())
            )
        }
        val serialized = array.toString()
        if (serialized.toByteArray(Charsets.UTF_8).size > MAX_SNAPSHOT_BYTES) return false
        return preferences.edit().putString(KEY_SNAPSHOT, serialized).commit()
    }

    private fun JSONObject.stringSet(key: String): Set<String> {
        val array = optJSONArray(key) ?: JSONArray()
        require(array.length() <= MAX_PERMISSIONS_PER_APP)
        return buildSet {
            for (index in 0 until array.length()) {
                val value = array.optString(index)
                if (value.isNotBlank() && value.length <= 255) add(value)
            }
        }
    }

    private fun List<String>.toJsonArray(): JSONArray = JSONArray().also { array ->
        forEach(array::put)
    }

    private companion object {
        const val KEY_SNAPSHOT = "snapshot"
        const val MAX_APP_RECORDS = 10_000
        const val MAX_PERMISSIONS_PER_APP = 512
        const val MAX_FIELD_LENGTH = 255
        const val MAX_SNAPSHOT_BYTES = 4 * 1024 * 1024
    }
}
