package com.shieldguard.app

import android.content.Context
import android.content.ActivityNotFoundException
import android.content.Intent
import android.provider.Settings
import android.net.Uri
import androidx.core.net.toUri
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.shieldguard.app.security.ApkInspection
import com.shieldguard.app.security.ApkInspector
import com.shieldguard.app.security.InstalledApp
import com.shieldguard.app.security.InstalledAppScanner
import com.shieldguard.app.security.AppSnapshotDiff
import com.shieldguard.app.security.AppSnapshotMonitor
import com.shieldguard.app.security.RiskLevel
import com.shieldguard.app.security.PermissionGrantClassifier
import com.shieldguard.app.security.ThreatFeedRepository
import com.shieldguard.app.security.ThreatFeedSnapshot
import com.shieldguard.app.security.SecurityEventLog
import com.shieldguard.app.security.SecurityEventType
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme {
                Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
                    ShieldGuardHome()
                }
            }
        }
    }
}

@Composable
private fun ShieldGuardHome() {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var apps by remember { mutableStateOf<List<InstalledApp>>(emptyList()) }
    var scanning by remember { mutableStateOf(false) }
    var scanned by remember { mutableStateOf(false) }
    var appSnapshotDiff by remember { mutableStateOf<AppSnapshotDiff?>(null) }
    val appSnapshotMonitor = remember(context) { AppSnapshotMonitor(context) }
    var error by remember { mutableStateOf<String?>(null) }
    var apkResult by remember { mutableStateOf<ApkInspection?>(null) }
    var apkScanning by remember { mutableStateOf(false) }
    var apkError by remember { mutableStateOf<String?>(null) }
    var urlInput by remember { mutableStateOf("") }
    var urlAssessment by remember { mutableStateOf<com.shieldguard.app.security.UrlRiskAssessment?>(null) }
    var networkSnapshot by remember { mutableStateOf<com.shieldguard.app.security.NetworkSnapshot?>(null) }
    var networkChecked by remember { mutableStateOf(false) }
    var privacyStatus by remember { mutableStateOf<String?>(null) }
    val threatFeedRepository = remember(context) { ThreatFeedRepository(context) }
    var threatFeedEnabled by remember { mutableStateOf(threatFeedRepository.updatesEnabled()) }
    var threatFeedSnapshot by remember { mutableStateOf<ThreatFeedSnapshot?>(null) }
    var threatFeedLoaded by remember { mutableStateOf(false) }
    var threatFeedUpdating by remember { mutableStateOf(false) }
    var threatFeedStatus by remember { mutableStateOf("Loading the local threat database…") }
    val securityEventLog = remember(context) { SecurityEventLog(context.filesDir) }
    var eventLogStatus by remember { mutableStateOf("Checking local event-log integrity…") }

    LaunchedEffect(securityEventLog) {
        eventLogStatus = withContext(Dispatchers.IO) {
            runCatching { securityEventLog.read() }.fold(
                { "Integrity verified • ${it.size} local event(s)." },
                { "Integrity warning • ${it.message ?: "event log unavailable"}" }
            )
        }
    }

    fun recordSecurityEvent(type: SecurityEventType) {
        scope.launch(Dispatchers.IO) {
            val result = runCatching { securityEventLog.append(type) }
            val message = result.fold(
                { "Integrity verified • ${it.size} local event(s)." },
                { "Integrity warning • ${it.message ?: "event log unavailable"}" }
            )
            withContext(Dispatchers.Main) { eventLogStatus = message }
        }
    }

    LaunchedEffect(threatFeedRepository) {
        threatFeedSnapshot = withContext(Dispatchers.IO) { threatFeedRepository.currentFeed() }
        threatFeedLoaded = true
        threatFeedStatus = if (threatFeedSnapshot == null) {
            "No signed phishing feed is stored on this device yet."
        } else {
            "Local signed feed loaded."
        }
    }

    val apkPicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        if (uri != null && !apkScanning) {
            apkScanning = true
            apkError = null
            apkResult = null
            scope.launch {
                try {
                    apkResult = withContext(Dispatchers.IO) { ApkInspector(context).inspect(uri) }
                    recordSecurityEvent(SecurityEventType.APK_INSPECTION_COMPLETED)
                } catch (e: Exception) {
                    apkError = e.message ?: "Unable to inspect this APK."
                } finally {
                    apkScanning = false
                }
            }
        }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize().padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        item {
            Text("ShieldGuard", style = MaterialTheme.typography.headlineLarge)
        }
        item {
            Text("Private, on-device security checks", style = MaterialTheme.typography.titleMedium)
        }
        item {
            Card {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Installed-app security advisor", style = MaterialTheme.typography.titleLarge)
                    Text("Review requested permissions and signing-certificate fingerprints. Analysis stays on this device.")
                    Text(if (BuildConfig.HYBRID_UPDATES_AVAILABLE)
                        "Hybrid build • URL checks are local; optional signed feed updates are off by default."
                    else "Offline build • no network permission.")
                    Button(
                        onClick = {
                            if (!scanning) {
                                scanning = true
                                error = null
                                scope.launch {
                                    try {
                                        val scanResult = withContext(Dispatchers.IO) {
                                            val found = InstalledAppScanner(context).scan()
                                            val diff = appSnapshotMonitor.compareAndStore(found)
                                            found to diff
                                        }
                                        apps = scanResult.first
                                        appSnapshotDiff = scanResult.second
                                        scanned = true
                                        recordSecurityEvent(SecurityEventType.APP_SCAN_COMPLETED)
                                    } catch (t: Exception) {
                                        error = t.message ?: "Unable to scan installed apps."
                                    } finally {
                                        scanning = false
                                    }
                                }
                            }
                        },
                        enabled = !scanning,
                        modifier = Modifier.fillMaxWidth()
                    ) { Text(if (scanning) "Scanning…" else "Scan installed apps") }
                }
            }
        }
        item {
            Card {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Inspect an APK file", style = MaterialTheme.typography.titleLarge)
                    Text("Select an APK from your device. Package metadata, requested permissions and signer fingerprint are inspected locally.")
                    Button(
                        onClick = { apkPicker.launch(arrayOf("application/vnd.android.package-archive", "application/octet-stream")) },
                        enabled = !apkScanning,
                        modifier = Modifier.fillMaxWidth()
                    ) { Text(if (apkScanning) "Inspecting…" else "Choose APK to inspect") }
                    if (apkScanning) CircularProgressIndicator()
                    apkError?.let { Text(it, color = MaterialTheme.colorScheme.error) }
                    apkResult?.let { result ->
                        HorizontalDivider()
                        Text(result.packageName, style = MaterialTheme.typography.titleMedium)
                        Text("Version: ${result.versionName} (${result.versionCode})")
                        Text("SDK range: min ${result.minSdk} • target ${result.targetSdk}")
                        Text("Requested permissions: ${result.permissions.size}")
                        Text(
                            "Isolated archive preflight: ${result.archiveSummary.entryCount} ZIP entries • " +
                                "${result.archiveSummary.dexFileCount} DEX files • " +
                                "${result.archiveSummary.nativeLibraryCount} native libraries"
                        )
                        Text(
                            "The manifest and any DEX/native entries passed bounded decompression, CRC and header checks in an isolated process.",
                            style = MaterialTheme.typography.bodySmall
                        )
                        Text(
                            "Declared expanded size: ${result.archiveSummary.totalUncompressedBytes / (1024 * 1024)} MB",
                            style = MaterialTheme.typography.bodySmall
                        )
                        result.signerSha256?.let { Text("Signer-set fingerprint: $it", style = MaterialTheme.typography.bodySmall) }
                        if (result.permissions.isNotEmpty()) {
                            Text("Requested permissions", style = MaterialTheme.typography.titleSmall)
                            result.permissions.forEach { Text("• $it", style = MaterialTheme.typography.bodySmall) }
                        }
                        Text("Important: metadata inspection does not prove that an APK is safe or malware-free.",
                            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                    }
                }
            }
        }
        item {
            Card {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Wi-Fi and network posture", style = MaterialTheme.typography.titleLarge)
                    Text("Checks Android's current network state locally. It does not scan nearby devices or inspect router settings.")
                    Button(
                        onClick = {
                            val manager = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
                            val active = manager.activeNetwork
                            val caps = active?.let { manager.getNetworkCapabilities(it) }
                            networkSnapshot = caps?.let {
                                com.shieldguard.app.security.NetworkSnapshot(
                                    isWifi = it.hasTransport(NetworkCapabilities.TRANSPORT_WIFI),
                                    isVpn = it.hasTransport(NetworkCapabilities.TRANSPORT_VPN),
                                    hasInternetCapability = it.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET),
                                    isValidated = it.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED),
                                    isCaptivePortal = it.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL),
                                    isMetered = !it.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
                                )
                            }
                            networkChecked = true
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) { Text("Check current network") }
                    if (networkChecked) {
                        val snapshot = networkSnapshot
                        if (snapshot == null) {
                            Text("No active network is currently reported by Android.")
                        } else {
                            Text(
                                when {
                                    snapshot.isVpn -> "VPN transport detected"
                                    snapshot.isWifi -> "Connected through Wi-Fi"
                                    else -> "Active network is not identified as Wi-Fi"
                                },
                                style = MaterialTheme.typography.titleMedium
                            )
                            val posture = com.shieldguard.app.security.NetworkPostureAnalyzer.assess(snapshot)
                            Text("Posture: " + posture.level.name)
                            posture.findings.forEach { finding ->
                                Text("• " + finding, style = MaterialTheme.typography.bodySmall)
                            }
                        }
                        Text(
                            "Limited connectivity checks only. Wi-Fi encryption, password strength and router firmware are not inspected; a normal result is not a security guarantee.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.error
                        )
                    }
                }
            }
        }
        item {
            Card {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Offline website risk check", style = MaterialTheme.typography.titleLarge)
                    Text("Check a URL locally for suspicious patterns. No website is opened and no data is sent.")
                    OutlinedTextField(
                        value = urlInput,
                        onValueChange = { urlInput = it; urlAssessment = null },
                        label = { Text("Website URL") },
                        placeholder = { Text("https://example.com") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Button(
                        onClick = {
                            urlAssessment = com.shieldguard.app.security.UrlRiskAnalyzer.analyze(
                                urlInput, threatFeedSnapshot?.urlHashes.orEmpty()
                            )
                            recordSecurityEvent(SecurityEventType.URL_CHECK_COMPLETED)
                        },
                        enabled = urlInput.isNotBlank() && threatFeedLoaded,
                        modifier = Modifier.fillMaxWidth()
                    ) { Text("Check URL on this device") }
                    urlAssessment?.let { result ->
                        HorizontalDivider()
                        if (!result.isValid) {
                            Text("Cannot check this URL", color = MaterialTheme.colorScheme.error)
                        } else {
                            val label = when (result.level) {
                                com.shieldguard.app.security.UrlRiskLevel.LOW -> "No obvious heuristic warning"
                                com.shieldguard.app.security.UrlRiskLevel.REVIEW -> "Suspicious patterns — review"
                                com.shieldguard.app.security.UrlRiskLevel.HIGH -> "High-risk patterns detected"
                                null -> "Unable to classify"
                            }
                            Text(label, style = MaterialTheme.typography.titleMedium)
                            Text("Host: " + result.host.orEmpty())
                            Text("Heuristic score: " + result.score + "/100")
                        }
                        result.reasons.forEach { Text("• " + it, style = MaterialTheme.typography.bodySmall) }
                        Text(
                            "This is an offline heuristic, not a live reputation lookup. A low score does not mean a site is safe, and false positives are possible.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.error
                        )
                    }
                }
            }
        }
        if (BuildConfig.HYBRID_UPDATES_AVAILABLE) {
            item {
                ThreatFeedCard(
                    enabled = threatFeedEnabled,
                    loaded = threatFeedLoaded,
                    snapshot = threatFeedSnapshot,
                    updating = threatFeedUpdating,
                    status = threatFeedStatus,
                    onEnabledChange = { enabled ->
                        threatFeedRepository.setUpdatesEnabled(enabled)
                        threatFeedEnabled = enabled
                        threatFeedStatus = if (enabled) {
                            "Updates enabled. No network request happens until you tap Check for updates."
                        } else {
                            "Updates disabled. Any previously downloaded feed remains available offline."
                        }
                    },
                    onUpdate = {
                        if (threatFeedEnabled && !threatFeedUpdating) {
                            threatFeedUpdating = true
                            threatFeedStatus = "Connecting to the signed feed endpoint…"
                            scope.launch {
                                try {
                                    val result = withContext(Dispatchers.IO) { threatFeedRepository.update() }
                                    threatFeedSnapshot = result.snapshot
                                    recordSecurityEvent(SecurityEventType.THREAT_FEED_UPDATE_COMPLETED)
                                    urlAssessment = null
                                    threatFeedStatus = if (result.changed) {
                                        "Verified and stored feed version " + result.snapshot.version + "."
                                    } else {
                                        "Threat feed is already current (version " + result.snapshot.version + ")."
                                    }
                                } catch (e: Exception) {
                                    threatFeedStatus = (e.message ?: "Threat-feed update failed.") +
                                        " The previous verified feed, if any, was retained."
                                } finally {
                                    threatFeedUpdating = false
                                }
                            }
                        }
                    }
                )
            }
        }
        item {
            Card {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Local security event log", style = MaterialTheme.typography.titleLarge)
                    Text("Records only event categories and timestamps. No URLs, app names, package IDs, file names, permissions, or scan details are stored.")
                    Text(eventLogStatus, style = MaterialTheme.typography.bodySmall)
                    Text("The HMAC chain detects record edits and reordering. App-private storage cannot prove that a valid log tail was not truncated; this is not a remote or forensic audit service.",
                        style = MaterialTheme.typography.bodySmall)
                }
            }
        }
        item {
            Card {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Privacy and local data", style = MaterialTheme.typography.titleLarge)
                    Text("Installed-app and URL results stay in memory only. APK inspection uses a temporary file that is deleted when inspection finishes.")
                    Button(
                        onClick = {
                            val cleanup = runCatching {
                                com.shieldguard.app.security.LocalDataManager.clearInspectionCache(context.cacheDir)
                            }
                            val cleanupResult = cleanup.getOrNull()
                            if (cleanupResult?.success == true) {
                                recordSecurityEvent(SecurityEventType.INSPECTION_CACHE_CLEARED)
                            }
                            apps = emptyList()
                            scanned = false
                            scanning = false
                            error = null
                            apkResult = null
                            apkError = null
                            urlInput = ""
                            urlAssessment = null
                            networkSnapshot = null
                            networkChecked = false
                            privacyStatus = when {
                                cleanup.isFailure -> "On-screen results cleared; temporary-file cleanup could not be fully verified."
                                cleanup.getOrThrow().success -> "On-screen results cleared. Removed " +
                                    cleanup.getOrThrow().deletedFiles + " temporary file(s)."
                                else -> "On-screen results cleared; some temporary files could not be removed."
                            }
                        },
                        enabled = !scanning && !apkScanning,
                        modifier = Modifier.fillMaxWidth()
                    ) { Text("Clear local results and inspection files") }
                    privacyStatus?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
                    Text(
                        "This only clears ShieldGuard's current results and its dedicated APK-inspection cache. It cannot clear data or permissions belonging to other apps.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error
                    )
                }
            }
        }
        item {
            if (scanning) CircularProgressIndicator()
        }
        item {
            error?.let { Text("Scan error: " + it, color = MaterialTheme.colorScheme.error) }
        }
        if (scanned) {
            item {
                Text(apps.size.toString() + " apps inspected", style = MaterialTheme.typography.titleMedium)
            }
            item {
                Text("Permission indicators are not proof of malicious behavior.")
            }
            appSnapshotDiff?.let { diff ->
                item { AppChangeSummaryCard(diff) }
            }
            items(apps, key = { it.packageName }) { app -> AppResultCard(app) }
        } else {
            item {
                Text("No installed-app scan has been run yet.")
            }
        }
    }
}

@Composable
private fun AppChangeSummaryCard(diff: AppSnapshotDiff) {
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text("Changes since previous scan", style = MaterialTheme.typography.titleMedium)
            if (!diff.baselineEstablished) {
                Text("Baseline created. Run another scan later to detect app and permission changes.")
            } else {
                Text("Newly installed: ${diff.newlyInstalledCount} • Removed: ${diff.removedCount}")
                Text("Apps with security-relevant changes: ${diff.changedApps.size}")
                diff.changedApps.take(8).forEach { change ->
                    Text(change.packageName, style = MaterialTheme.typography.labelLarge)
                    change.changes.forEach { reason ->
                        Text("• " + reason, style = MaterialTheme.typography.bodySmall)
                    }
                }
                if (diff.changedApps.size > 8) Text("And ${diff.changedApps.size - 8} more changed apps.")
                if (diff.changedApps.isEmpty() && diff.newlyInstalledCount == 0 && diff.removedCount == 0) {
                    Text("No app inventory, signer, version, permission or special-access changes detected.")
                }
            }
            if (!diff.snapshotSaved) {
                Text(
                    "Warning: the latest comparison could not be saved. Change detection may repeat on the next scan.",
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.bodySmall
                )
            }
            Text(
                "Changes are review signals, not malware verdicts. App metadata is stored privately on this device.",
                style = MaterialTheme.typography.bodySmall
            )
        }
    }
}

@Composable
private fun ThreatFeedCard(
    enabled: Boolean,
    loaded: Boolean,
    snapshot: ThreatFeedSnapshot?,
    updating: Boolean,
    status: String,
    onEnabledChange: (Boolean) -> Unit,
    onUpdate: () -> Unit
) {
    Card {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Optional phishing threat updates", style = MaterialTheme.typography.titleLarge)
            Row(verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
                Checkbox(checked = enabled, onCheckedChange = onEnabledChange)
                Text("Enable online updates (off by default)")
            }
            Text(
                "Downloads signed hashes of verified, online phishing URLs over HTTPS. " +
                    "Your checked URLs are never sent to PhishTank. Updates are manual; there is no background polling."
            )
            snapshot?.let {
                Text("Local feed: version " + it.version + " • " + it.urlHashes.size + " URL hashes")
                Text("Feed generated: " + it.generatedAt, style = MaterialTheme.typography.bodySmall)
                if (it.urlHashes.isEmpty()) {
                    Text(
                        "The bootstrap feed is empty. Phishing matches will become available after the signed publisher's first successful run.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error
                    )
                }
            }
            Text(status, style = MaterialTheme.typography.bodySmall)
            Button(
                onClick = onUpdate,
                enabled = enabled && loaded && !updating,
                modifier = Modifier.fillMaxWidth()
            ) { Text(if (updating) "Updating…" else "Check for threat updates") }
        }
    }
}

@Composable
private fun AppResultCard(app: InstalledApp) {
    val riskLabel = when (app.risk.level) {
        RiskLevel.LOW -> "LOW"
        RiskLevel.MODERATE -> "REVIEW"
        RiskLevel.HIGH -> "HIGH REVIEW"
    }
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(5.dp)) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Text(app.label, style = MaterialTheme.typography.titleMedium)
                Text(riskLabel + " • " + app.risk.score + "/100")
            }
            Text(app.packageName, style = MaterialTheme.typography.bodySmall)
            Text("Version: " + app.versionName + " (" + app.versionCode + ") • " +
                (if (app.isSystemApp) "System app" else "User app"))
            Text("Declared permission requests: " + app.requestedPermissions.size)
            Text("Granted runtime permissions: " + app.grantedPermissions.size)
            Text("Declared special access: " + app.declaredSpecialAccessPermissions.size)
            Text("Active special access confirmed by Android: " + app.activeSpecialAccessPermissions.size)
            app.activeSpecialAccessPermissions.forEach { permission ->
                val label = when (permission) {
                    PermissionGrantClassifier.SYSTEM_ALERT_WINDOW -> "Overlay access is active"
                    PermissionGrantClassifier.REQUEST_INSTALL_PACKAGES -> "Install-unknown-apps access is active"
                    "android.permission.WRITE_SETTINGS" -> "Modify-system-settings access is active"
                    "android.permission.PACKAGE_USAGE_STATS" -> "App-usage history access is active"
                    "android.permission.MANAGE_EXTERNAL_STORAGE" -> "All-files access is active"
                    else -> permission
                }
                Text("• " + label, style = MaterialTheme.typography.bodySmall)
            }
            Text("Risk indicators: " + app.risk.indicators.size)
            app.risk.indicators.take(4).forEach {
                Text("• " + it, style = MaterialTheme.typography.bodySmall)
            }
            app.signerSha256?.let {
                Text("Signer-set fingerprint: " + it.take(24) + "…", style = MaterialTheme.typography.labelSmall)
            }
            Text(
                "Runtime grants use Android's permission flags. Overlay and app-install special access are checked separately through Android AppOps; declared requests alone do not mean access is active.",
                style = MaterialTheme.typography.bodySmall
            )
            val context = LocalContext.current
            OutlinedButton(
                onClick = {
                    val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                        data = ("package:" + app.packageName).toUri()
                    }
                    try {
                        context.startActivity(intent)
                    } catch (_: ActivityNotFoundException) {
                        Toast.makeText(context, "Android app settings are unavailable.", Toast.LENGTH_SHORT).show()
                    } catch (_: SecurityException) {
                        Toast.makeText(context, "Android blocked opening app settings.", Toast.LENGTH_SHORT).show()
                    }
                },
                modifier = Modifier.fillMaxWidth()
            ) { Text("Manage permissions in Android settings") }
        }
    }
}

