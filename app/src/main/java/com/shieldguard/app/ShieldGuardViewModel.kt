package com.shieldguard.app

import android.content.Context
import androidx.compose.runtime.MutableState
import androidx.compose.runtime.mutableStateOf
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.shieldguard.app.security.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Owns screen state and security operations across Activity configuration changes.
 * No Activity, View, or lifecycle-bound Context is retained by this class.
 */
class ShieldGuardViewModel : ViewModel() {
    val apps: MutableState<List<InstalledApp>> = mutableStateOf<List<InstalledApp>>(emptyList())
    val scanning: MutableState<Boolean> = mutableStateOf(false)
    val scanned: MutableState<Boolean> = mutableStateOf(false)
    val appSnapshotDiff: MutableState<AppSnapshotDiff?> = mutableStateOf<AppSnapshotDiff?>(null)
    val error: MutableState<String?> = mutableStateOf<String?>(null)
    val apkResult: MutableState<ApkInspection?> = mutableStateOf<ApkInspection?>(null)
    val apkScanning: MutableState<Boolean> = mutableStateOf(false)
    val apkError: MutableState<String?> = mutableStateOf<String?>(null)
    val urlInput: MutableState<String> = mutableStateOf("")
    val urlAssessment: MutableState<UrlRiskAssessment?> = mutableStateOf<UrlRiskAssessment?>(null)
    val networkSnapshot: MutableState<NetworkSnapshot?> = mutableStateOf<NetworkSnapshot?>(null)
    val networkChecked: MutableState<Boolean> = mutableStateOf(false)
    val privacyStatus: MutableState<String?> = mutableStateOf<String?>(null)
    val threatFeedEnabled: MutableState<Boolean> = mutableStateOf(false)
    val threatFeedSnapshot: MutableState<ThreatFeedSnapshot?> = mutableStateOf<ThreatFeedSnapshot?>(null)
    val threatFeedLoaded: MutableState<Boolean> = mutableStateOf(false)
    val threatFeedUpdating: MutableState<Boolean> = mutableStateOf(false)
    val threatFeedStatus: MutableState<String> = mutableStateOf("Loading the local threat database…")
    val eventLogStatus: MutableState<String> = mutableStateOf("Checking local event-log integrity…")

    val scope get() = viewModelScope

    private lateinit var appContext: Context
    private lateinit var appSnapshotMonitorInstance: AppSnapshotMonitor
    private lateinit var threatFeedRepositoryInstance: ThreatFeedRepository
    private lateinit var securityEventLogInstance: SecurityEventLog

    val appSnapshotMonitor: AppSnapshotMonitor get() = appSnapshotMonitorInstance
    val threatFeedRepository: ThreatFeedRepository get() = threatFeedRepositoryInstance
    val securityEventLog: SecurityEventLog get() = securityEventLogInstance

    private var initialized = false

    fun initialize(context: Context) {
        if (initialized) return
        appContext = context.applicationContext
        appSnapshotMonitorInstance = AppSnapshotMonitor(appContext)
        threatFeedRepositoryInstance = ThreatFeedRepository(appContext)
        securityEventLogInstance = SecurityEventLog(appContext.filesDir)
        initialized = true
        threatFeedEnabled.value = threatFeedRepository.updatesEnabled()

        viewModelScope.launch {
            val feed = withContext(Dispatchers.IO) { threatFeedRepository.currentFeed() }
            threatFeedSnapshot.value = feed
            threatFeedLoaded.value = true
            threatFeedStatus.value = if (feed == null) {
                "No signed phishing feed is stored on this device yet."
            } else {
                "Local signed feed loaded."
            }
        }
        viewModelScope.launch {
            eventLogStatus.value = withContext(Dispatchers.IO) {
                runCatching { securityEventLog.read() }.fold(
                    { "Integrity verified • ${it.size} local event(s)." },
                    { "Integrity warning • ${it.message ?: "event log unavailable"}" }
                )
            }
        }
    }

    fun recordSecurityEvent(type: SecurityEventType) {
        if (!initialized) return
        viewModelScope.launch {
            eventLogStatus.value = withContext(Dispatchers.IO) {
                runCatching { securityEventLog.append(type) }.fold(
                    { "Integrity verified • ${it.size} local event(s)." },
                    { "Integrity warning • ${it.message ?: "event log unavailable"}" }
                )
            }
        }
    }
}
