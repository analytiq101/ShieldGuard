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
                if (before.signerSha256 != null && now.signerSha256 != null &&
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
        val current = apps.associate { app ->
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
        return try {
            val array = JSONArray(raw)
            val result = LinkedHashMap<String, AppSnapshotRecord>(array.length())
            for (index in 0 until array.length()) {
                val item = array.getJSONObject(index)
                val packageName = item.getString("package")
                require(packageName.isNotBlank() && packageName.length <= 255)
                val snapshot = AppSnapshotRecord(
                    packageName,
                    item.optString("version", "Unknown"),
                    item.optString("signer").takeIf { it.isNotBlank() },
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
        return preferences.edit().putString(KEY_SNAPSHOT, array.toString()).commit()
    }

    private fun JSONObject.stringSet(key: String): Set<String> {
        val array = optJSONArray(key) ?: JSONArray()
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

    private companion object { const val KEY_SNAPSHOT = "snapshot" }
}
