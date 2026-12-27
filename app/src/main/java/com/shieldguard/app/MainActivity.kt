package com.shieldguard.app

import android.os.Bundle
import android.content.Intent
import android.provider.Settings
import android.provider.OpenableColumns
import android.net.Uri
import java.io.File
import java.io.FileOutputStream
import java.util.Date
import java.text.DateFormat
import java.security.KeyFactory
import java.security.PublicKey
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.shieldguard.app.security.InstalledApp
import com.shieldguard.app.security.DevicePostureAnalyzer
import com.shieldguard.app.security.DevicePostureReport
import com.shieldguard.app.security.InstalledAppScanner
import com.shieldguard.app.security.InstalledAppScanSummary
import com.shieldguard.app.security.ApkStagingCleanup
import com.shieldguard.app.security.ApkStaticAnalyzer
import com.shieldguard.app.security.ApkStaticReport
import com.shieldguard.app.security.ApkFindingSeverity
import com.shieldguard.app.security.AndroidApkAnalyzer
import com.shieldguard.app.security.ApkManifestReport
import com.shieldguard.app.security.ApkSignatureAnalyzer
import com.shieldguard.app.security.ApkSignatureReport
import com.shieldguard.app.security.FileSafetyAnalyzer
import com.shieldguard.app.security.FileSafetyReport
import com.shieldguard.app.security.FileFindingSeverity
import com.shieldguard.app.security.ApkSignerConsistency
import com.shieldguard.app.security.ApkSignerConsistencyAnalyzer
import com.shieldguard.app.security.PermissionGrantState
import com.shieldguard.app.security.RiskLevel
import com.shieldguard.app.security.UrlAssessment
import com.shieldguard.app.security.UrlRisk
import com.shieldguard.app.security.UrlSafetyAnalyzer
import com.shieldguard.app.security.SharedUrlExtractor
import com.shieldguard.app.security.ThreatFeedCache
import com.shieldguard.app.security.ThreatFeedRepository
import com.shieldguard.app.security.ThreatFeedVersionStore
import com.shieldguard.app.security.VerifiedThreatFeed
import com.shieldguard.app.security.ScanHistoryStore
import com.shieldguard.app.security.ScanHistoryEntry
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : ComponentActivity() {
    private var pendingSharedText by mutableStateOf<String?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        pendingSharedText = sharedTextFromIntent(intent)
        setContent {
            MaterialTheme {
                Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
                    MalwareMoatHome(
                        sharedText = pendingSharedText,
                        onSharedTextConsumed = { pendingSharedText = null }
                    )
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        pendingSharedText = sharedTextFromIntent(intent)
    }

    private fun sharedTextFromIntent(intent: Intent?): String? {
        if (intent?.action != Intent.ACTION_SEND) return null
        if (intent.type?.substringBefore(';')?.trim()?.equals("text/plain", ignoreCase = true) != true) {
            return null
        }
        return intent.getCharSequenceExtra(Intent.EXTRA_TEXT)?.toString()
            ?.takeIf { it.length <= SharedUrlExtractor.MAX_SHARED_TEXT_LENGTH }
    }
}

@Composable
private fun MalwareMoatHome(
    sharedText: String?,
    onSharedTextConsumed: () -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val feedPublicKey: PublicKey? = remember {
        if (BuildConfig.THREAT_FEED_PUBLIC_KEY_BASE64.isBlank()) null
        else runCatching {
            val encoded = Base64.getDecoder().decode(BuildConfig.THREAT_FEED_PUBLIC_KEY_BASE64)
            KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(encoded))
        }.getOrNull()
    }
    val feedConfigurationError = remember {
        when {
            !BuildConfig.HYBRID_UPDATES_AVAILABLE -> "Offline build: threat-feed networking is disabled."
            BuildConfig.THREAT_FEED_URL.isBlank() -> "No release-controlled threat-feed URL is configured."
            BuildConfig.THREAT_FEED_PUBLIC_KEY_BASE64.isBlank() -> "No release-pinned threat-feed public key is configured."
            feedPublicKey == null -> "The configured threat-feed public key is invalid."
            else -> null
        }
    }
    val feedRepository = remember(context) {
        ThreatFeedRepository(
            ThreatFeedCache(File(context.filesDir, "security/threat-feed.cache")),
            ThreatFeedVersionStore(context)
        )
    }
    var activeThreatFeed by remember { mutableStateOf<VerifiedThreatFeed?>(null) }
    var feedStatus by remember { mutableStateOf("Checking signed threat-feed cache…") }
    var feedUpdating by remember { mutableStateOf(false) }
    var apps by remember { mutableStateOf<List<InstalledApp>>(emptyList()) }
    var appScanSummary by remember { mutableStateOf<InstalledAppScanSummary?>(null) }
    var scanning by remember { mutableStateOf(false) }
    var scanned by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    var urlInput by remember { mutableStateOf("") }
    var urlAssessment by remember { mutableStateOf<UrlAssessment?>(null) }
    var apkReport by remember { mutableStateOf<ApkStaticReport?>(null) }
    var apkManifestReport by remember { mutableStateOf<ApkManifestReport?>(null) }
    var apkSignatureReport by remember { mutableStateOf<ApkSignatureReport?>(null) }
    var apkSignerConsistency by remember { mutableStateOf<ApkSignerConsistency?>(null) }
    var apkScanning by remember { mutableStateOf(false) }
    var apkError by remember { mutableStateOf<String?>(null) }
    var fileReport by remember { mutableStateOf<FileSafetyReport?>(null) }
    var fileScanning by remember { mutableStateOf(false) }
    var fileError by remember { mutableStateOf<String?>(null) }
    val historyStore = remember(context) { ScanHistoryStore(File(context.filesDir, "security/scan-history.log")) }
    var scanHistory by remember { mutableStateOf<List<ScanHistoryEntry>>(emptyList()) }
    val recordHistory: (String, String, String) -> Unit = { category, verdict, summary ->
        scope.launch {
            val updated = runCatching {
                withContext(Dispatchers.IO) { historyStore.record(category, verdict, summary) }
            }.getOrNull()
            if (updated != null) scanHistory = updated
        }
    }
    var sharedLinkMessage by remember { mutableStateOf<String?>(null) }

    LaunchedEffect(sharedText, feedStatus, activeThreatFeed) {
        val incomingText = sharedText ?: return@LaunchedEffect
        if (feedStatus == "Checking signed threat-feed cache…") return@LaunchedEffect
        val sharedUrl = SharedUrlExtractor.extract(incomingText)
        if (sharedUrl == null) {
            sharedLinkMessage = "No single supported web link was found in the shared text. Nothing was opened."
        } else {
            urlInput = sharedUrl
            val unexpiredFeed = activeThreatFeed?.takeIf {
                it.expiresAtEpochSeconds > System.currentTimeMillis() / 1000L
            }
            val assessment = UrlSafetyAnalyzer.analyze(sharedUrl, unexpiredFeed)
            urlAssessment = assessment
            val verdict = when (assessment.risk) {
                UrlRisk.HIGH_RISK -> "HIGH"
                UrlRisk.REVIEW -> "REVIEW"
                UrlRisk.INVALID -> "INCOMPLETE"
                UrlRisk.NO_LOCAL_WARNING -> "LOW"
            }
            recordHistory("URL", verdict, assessment.host ?: "Shared address could not be parsed")
            sharedLinkMessage = "Shared link checked locally. Review the result below; MalwareMoat did not open it."
        }
        onSharedTextConsumed()
    }

    LaunchedEffect(Unit) {
        withContext(Dispatchers.IO) {
            ApkStagingCleanup.cleanup(context.cacheDir)
            historyStore.read()
        }.also { scanHistory = it }
    }

    LaunchedEffect(feedPublicKey, feedConfigurationError) {
        if (feedConfigurationError != null || feedPublicKey == null) {
            feedStatus = feedConfigurationError ?: "Threat-feed configuration unavailable."
        } else {
            try {
                val cached = withContext(Dispatchers.IO) {
                    feedRepository.load(feedPublicKey, System.currentTimeMillis() / 1000L)
                }
                activeThreatFeed = cached
                feedStatus = if (cached == null) {
                    "No verified feed is cached yet. Update to download the release-signed feed."
                } else {
                    "Verified feed v${cached.version} loaded • ${cached.blockedDomains.size} domains."
                }
            } catch (t: Exception) {
                activeThreatFeed = null
                feedStatus = "Cached feed rejected: " + (t.message ?: "verification failed")
            }
        }
    }

    val apkPicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        if (uri != null && !apkScanning) {
            apkScanning = true
            apkError = null
            apkReport = null
            apkManifestReport = null
            apkSignatureReport = null
            apkSignerConsistency = null
            scope.launch {
                var stagedFile: File? = null
                try {
                    val inspection = withContext(Dispatchers.IO) {
                        val input = context.contentResolver.openInputStream(uri)
                            ?: error("Unable to read the selected file.")
                        val stagedApk = File.createTempFile("shieldguard-apk-", ".apk", context.cacheDir)
                        stagedFile = stagedApk
                        input.use { source ->
                            FileOutputStream(stagedApk).use { target ->
                                val buffer = ByteArray(16 * 1024)
                                var total = 0L
                                while (true) {
                                    val read = source.read(buffer)
                                    if (read < 0) break
                                    total += read
                                    require(total <= ApkStaticAnalyzer.DEFAULT_MAX_FILE_BYTES) {
                                        "Selected file exceeds the 512 MiB inspection limit."
                                    }
                                    target.write(buffer, 0, read)
                                }
                            }
                        }
                        val archive = ApkStaticAnalyzer().analyze(stagedFile!!)
                        val manifest = AndroidApkAnalyzer(context.packageManager).analyze(stagedFile!!)
                        val signature = ApkSignatureAnalyzer().analyze(stagedFile!!)
                        Triple(archive, manifest, signature)
                    }
                    apkReport = inspection.first
                    apkManifestReport = inspection.second
                    apkSignatureReport = inspection.third
                    apkSignerConsistency = ApkSignerConsistencyAnalyzer.compare(
                        manifestParsed = inspection.second.parsed,
                        androidSignerSha256 = inspection.second.signerSha256,
                        signatureVerified = inspection.third.verified,
                        verifiedSignerSha256 = inspection.third.signerSha256
                    )
                    val severity = when {
                        apkSignerConsistency == ApkSignerConsistency.MISMATCH ||
                            inspection.first.findings.any { it.severity == ApkFindingSeverity.HIGH } -> "HIGH"
                        !inspection.third.verified || inspection.first.findings.any { it.severity == ApkFindingSeverity.REVIEW } ||
                            inspection.second.permissionRisk?.level != RiskLevel.LOW -> "REVIEW"
                        else -> "LOW"
                    }
                    recordHistory("APK", severity, inspection.second.packageName ?: "Package metadata unavailable")
                } catch (t: Exception) {
                    apkError = t.message ?: "Unable to inspect the selected APK."
                    recordHistory("APK", "INCOMPLETE", "APK inspection did not complete; temporary copy was scheduled for deletion.")
                } finally {
                    stagedFile?.delete()
                    apkScanning = false
                }
            }
        }
    }

    val filePicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        if (uri != null && !fileScanning) {
            fileScanning = true
            fileError = null
            fileReport = null
            scope.launch {
                try {
                    fileReport = withContext(Dispatchers.IO) {
                        val displayName = runCatching {
                            context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
                                ?.use { cursor -> if (cursor.moveToFirst()) cursor.getString(0) else null }
                        }.getOrNull() ?: "selected file"
                        val stream = context.contentResolver.openInputStream(uri) ?: error("Unable to open the selected file.")
                        stream.use { FileSafetyAnalyzer().analyze(it, displayName) }
                    }
                    fileReport?.let { report ->
                        val verdict = when {
                            !report.readable -> "INCOMPLETE"
                            report.findings.any { it.severity == FileFindingSeverity.HIGH } -> "HIGH"
                            report.reviewRequired -> "REVIEW"
                            else -> "LOW"
                        }
                        recordHistory("FILE", verdict, "${report.detectedType} • ${report.sizeBytes} bytes")
                    }
                } catch (t: Exception) {
                    fileError = t.message ?: "Unable to inspect the selected file."
                    recordHistory("FILE", "INCOMPLETE", "File inspection did not complete; no safety conclusion was produced.")
                } finally { fileScanning = false }
            }
        }
    }

    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        Text("MalwareMoat", style = MaterialTheme.typography.headlineLarge)
        Text("Private, on-device security checks", style = MaterialTheme.typography.titleMedium)

        // Shared links arrive while the activity is at the top of the screen.
        // Surface the verdict here so users do not have to hunt for the URL card.
        if (sharedLinkMessage != null) {
            Card {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Shared-link result", style = MaterialTheme.typography.titleLarge)
                    Text(sharedLinkMessage!!)
                    urlAssessment?.let { assessment ->
                        Text(
                            when (assessment.risk) {
                                UrlRisk.HIGH_RISK -> "HIGH RISK"
                                UrlRisk.REVIEW -> "REVIEW"
                                UrlRisk.INVALID -> "NOT CHECKED"
                                UrlRisk.NO_LOCAL_WARNING -> "NO LOCAL WARNING"
                            },
                            style = MaterialTheme.typography.titleMedium
                        )
                        Text(assessment.explanation)
                        assessment.findings.take(3).forEach { finding ->
                            Text("• ${finding.title}: ${finding.detail}", style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
            }
        }

        var posture by remember(context) { mutableStateOf(DevicePostureAnalyzer.inspect(context)) }
        Card {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Device security posture", style = MaterialTheme.typography.titleLarge)
                Text("Checks Android-exposed security settings. These are configuration indicators, not proof that a device is compromised or clean.")
                Text("Screen lock: " + posture.screenLockLabel)
                Text("File-based/device encryption: " + posture.encryptionLabel)
                Text("USB debugging (ADB): " + posture.adbLabel)
                Text("Developer options: " + posture.developerOptionsLabel)
                Text("Build integrity indicator: " + posture.buildLabel)
                posture.findings.forEach { finding ->
                    Text("• " + finding, style = MaterialTheme.typography.bodySmall)
                }
                Button(onClick = { posture = DevicePostureAnalyzer.inspect(context) }, modifier = Modifier.fillMaxWidth()) {
                    Text("Refresh device checks")
                }
            }
        }
        Card {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Installed-app security advisor", style = MaterialTheme.typography.titleLarge)
                Text("Review requested permissions, runtime grant status, and signing-certificate fingerprints. Analysis stays on this device.")
                Text(if (BuildConfig.HYBRID_UPDATES_AVAILABLE)
                    "Hybrid build • scanning is on-device; signed-feed updates require release-pinned feed configuration."
                else "Offline build • no network permission.")
                Button(
                    onClick = {
                        if (!scanning) {
                            scanning = true
                            error = null
                            // Do not leave a previous inventory visible as if this scan succeeded.
                            apps = emptyList()
                            appScanSummary = null
                            scanned = false
                            scope.launch {
                                try {
                                    val result = withContext(Dispatchers.IO) { InstalledAppScanner(context).scan() }
                                    apps = result
                                    appScanSummary = InstalledAppScanSummary.from(result)
                                    scanned = true
                                    val high = result.count { it.risk.level == RiskLevel.HIGH }
                                    val review = result.count { it.risk.level == RiskLevel.MODERATE }
                                    recordHistory("APP_SCAN", if (high > 0) "HIGH" else if (review > 0) "REVIEW" else "LOW",
                                        "${result.size} apps inspected • $high high-review • $review review")
                                } catch (t: Exception) {
                                    error = t.message ?: "Unable to scan installed apps."
                                    recordHistory("APP_SCAN", "INCOMPLETE", "Installed-app inventory was incomplete; partial results were discarded.")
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
        Card {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("APK file security inspection", style = MaterialTheme.typography.titleLarge)
                Text("Select an APK for bounded, on-device archive inspection. The temporary copy is deleted after the scan.")
                Button(
                    onClick = { apkPicker.launch(arrayOf("application/vnd.android.package-archive", "application/octet-stream")) },
                    enabled = !apkScanning,
                    modifier = Modifier.fillMaxWidth()
                ) { Text(if (apkScanning) "Inspecting APK…" else "Choose APK to inspect") }
                apkError?.let { Text(it, color = MaterialTheme.colorScheme.error) }
                apkReport?.let { report ->
                    Text(report.fileName, style = MaterialTheme.typography.titleMedium)
                    Text(if (report.isReadableArchive) "Readable archive" else "Archive could not be inspected")
                    Text("Entries: ${report.entryCount} • DEX files: ${report.dexFileCount} • Native libraries: ${report.nativeLibraryCount}")
                    report.findings.forEach { finding ->
                        val label = when (finding.severity) {
                            ApkFindingSeverity.INFO -> "INFO"
                            ApkFindingSeverity.REVIEW -> "REVIEW"
                            ApkFindingSeverity.HIGH -> "HIGH"
                        }
                        Text("$label • ${finding.title}: ${finding.detail}", style = MaterialTheme.typography.bodySmall)
                    }
                }
                apkManifestReport?.let { manifest ->
                    HorizontalDivider()
                    Text("Android manifest and signer analysis", style = MaterialTheme.typography.titleMedium)
                    if (manifest.parsed) {
                        Text("Package: " + (manifest.packageName ?: "unknown"))
                        Text("Version: " + (manifest.versionName ?: "not declared") +
                            " • min SDK: " + (manifest.minSdk ?: "unknown") +
                            " • target SDK: " + (manifest.targetSdk ?: "unknown"))
                        Text("Debuggable: " + manifest.debuggable +
                            " • backup allowed: " + manifest.allowBackup +
                            " • manifest cleartext flag set: " + manifest.cleartextTrafficFlagSet +
                            " • test-only: " + manifest.testOnly)
                        Text("Android 7.0+ Network Security Config can override the cleartext flag; domain-specific rules are not inspected here.", style = MaterialTheme.typography.bodySmall)
                        manifest.permissionRisk?.let { permissionRisk ->
                            Text("Declared permission risk: " + permissionRisk.level + " • " + permissionRisk.score + "/100 (requested capabilities, not proof of active grants or malware)")
                            permissionRisk.indicators.take(6).forEach { indicator ->
                                Text("• " + indicator, style = MaterialTheme.typography.bodySmall)
                            }
                            permissionRisk.recommendations.forEach { recommendation ->
                                Text("Suggested check: " + recommendation, style = MaterialTheme.typography.bodySmall)
                            }
                        }
                        manifest.componentExposure?.let { exposure ->
                            HorizontalDivider()
                            Text("Exported component exposure", style = MaterialTheme.typography.titleSmall)
                            Text(
                                "Exported activities: ${exposure.exportedActivityCount} • unprotected: ${exposure.unprotectedActivityCount}",
                                style = MaterialTheme.typography.bodySmall
                            )
                            Text(
                                "Exported services: ${exposure.exportedServiceCount} • unprotected: ${exposure.unprotectedServiceCount}",
                                style = MaterialTheme.typography.bodySmall
                            )
                            Text(
                                "Exported receivers: ${exposure.exportedReceiverCount} • unprotected: ${exposure.unprotectedReceiverCount}",
                                style = MaterialTheme.typography.bodySmall
                            )
                            Text(
                                "Exported providers: ${exposure.exportedProviderCount} • unprotected reads: ${exposure.unprotectedProviderReadCount} • unprotected writes: ${exposure.unprotectedProviderWriteCount}",
                                style = MaterialTheme.typography.bodySmall
                            )
                            exposure.findings.forEach { finding ->
                                Text("REVIEW • " + finding, style = MaterialTheme.typography.bodySmall)
                            }
                            Text(
                                "Exported components may be intentional. These counts identify externally reachable entry points, not confirmed vulnerabilities; review component behavior, URI grants, and access controls.",
                                style = MaterialTheme.typography.bodySmall
                            )
                        }
                        Text("Requested permissions: " + manifest.requestedPermissions.size)
                        manifest.requestedPermissions.take(12).forEach {
                            Text("• " + it, style = MaterialTheme.typography.bodySmall)
                        }
                        if (manifest.requestedPermissions.size > 12) {
                            Text("…and " + (manifest.requestedPermissions.size - 12) + " more")
                        }
                        manifest.signerSha256.forEachIndexed { index, fingerprint ->
                            Text("Signer " + (index + 1) + " SHA-256: " + fingerprint,
                                style = MaterialTheme.typography.bodySmall)
                        }
                        manifest.findings.forEach {
                            Text("• " + it, style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.error)
                        }
                    } else {
                        Text(manifest.error ?: "Manifest metadata unavailable.")
                    }
                }
                apkSignerConsistency?.let { consistency ->
                    HorizontalDivider()
                    Text("Independent signer cross-check", style = MaterialTheme.typography.titleMedium)
                    when (consistency) {
                        ApkSignerConsistency.MATCH -> Text(
                            "Signer sets agree between Android metadata and cryptographic verification.",
                            color = MaterialTheme.colorScheme.primary
                        )
                        ApkSignerConsistency.MISMATCH -> Text(
                            "CRITICAL: Android metadata and cryptographic verification report different signer certificates. Treat this APK as untrusted.",
                            color = MaterialTheme.colorScheme.error
                        )
                        ApkSignerConsistency.UNAVAILABLE -> Text(
                            "Signer cross-check unavailable: one or both independent inspections did not return a valid signer set.",
                            color = MaterialTheme.colorScheme.error
                        )
                    }
                }
                apkSignatureReport?.let { signature ->
                    HorizontalDivider()
                    Text("Cryptographic APK signature verification", style = MaterialTheme.typography.titleMedium)
                    Text(if (signature.verified) "Signature verification passed" else "Signature verification failed or unavailable",
                        color = if (signature.verified) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error)
                    if (signature.verified) {
                        Text("Verified schemes: " + signature.verifiedSchemes.joinToString(", "))
                        signature.signerSha256.forEachIndexed { index, fingerprint ->
                            Text("Verified signer " + (index + 1) + " SHA-256: " + fingerprint,
                                style = MaterialTheme.typography.bodySmall)
                        }
                    }
                    signature.errors.take(8).forEach { Text("Error: " + it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error) }
                    signature.warnings.take(8).forEach { Text("Warning: " + it, style = MaterialTheme.typography.bodySmall) }
                    signature.error?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error) }
                    Text("This verifies APK signing integrity, not whether the signer is trustworthy or the app is malware-free.",
                        style = MaterialTheme.typography.bodySmall)
                }
                Text("Inspection combines archive structure, Android manifest metadata, signer fingerprints, and cryptographic signature verification. A valid signature proves integrity under its signing key, not publisher identity or safety.", style = MaterialTheme.typography.bodySmall)
            }
        }
        Card {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Downloaded-file safety check", style = MaterialTheme.typography.titleLarge)
                Text("Select a downloaded file or document for bounded, local signature and filename checks. The file is streamed, not uploaded or executed.")
                Button(onClick = { filePicker.launch(arrayOf("*/*")) }, enabled = !fileScanning, modifier = Modifier.fillMaxWidth()) {
                    Text(if (fileScanning) "Inspecting file…" else "Choose file to inspect")
                }
                fileError?.let { Text(it, color = MaterialTheme.colorScheme.error) }
                fileReport?.let { report ->
                    Text(report.fileName, style = MaterialTheme.typography.titleMedium)
                    Text(if (report.readable) "Inspected • ${report.sizeBytes} bytes • ${report.detectedType}" else "Inspection incomplete")
                    report.sha256?.let { Text("SHA-256: $it", style = MaterialTheme.typography.bodySmall) }
                    report.findings.forEach { finding ->
                        val label = when (finding.severity) {
                            FileFindingSeverity.INFO -> "INFO"
                            FileFindingSeverity.REVIEW -> "REVIEW"
                            FileFindingSeverity.HIGH -> "HIGH"
                        }
                        Text("$label • ${finding.title}: ${finding.detail}", style = MaterialTheme.typography.bodySmall)
                    }
                }
                Text("This is basic file triage, not antivirus scanning. Archives are not extracted; unknown or unflagged files are not guaranteed safe.", style = MaterialTheme.typography.bodySmall)
            }
        }
        Card {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Phishing and suspicious-URL check", style = MaterialTheme.typography.titleLarge)
                Text("Inspect a link locally before opening it. No connection is made and no browsing history is collected.")
                sharedLinkMessage?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
                OutlinedTextField(
                    value = urlInput,
                    onValueChange = { urlInput = it; urlAssessment = null },
                    label = { Text("Website address") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Button(
                    onClick = {
                        val unexpiredFeed = activeThreatFeed?.takeIf {
                            it.expiresAtEpochSeconds > System.currentTimeMillis() / 1000L
                        }
                        urlAssessment = UrlSafetyAnalyzer.analyze(urlInput, unexpiredFeed)
                        urlAssessment?.let { assessment ->
                            val verdict = when (assessment.risk) {
                                UrlRisk.HIGH_RISK -> "HIGH"
                                UrlRisk.REVIEW -> "REVIEW"
                                UrlRisk.INVALID -> "INCOMPLETE"
                                UrlRisk.NO_LOCAL_WARNING -> "LOW"
                            }
                            recordHistory("URL", verdict, assessment.host ?: "Address could not be parsed")
                        }
                    },
                    enabled = urlInput.isNotBlank(),
                    modifier = Modifier.fillMaxWidth()
                ) { Text("Check URL") }
                urlAssessment?.let { assessment ->
                    val heading = when (assessment.risk) {
                        UrlRisk.NO_LOCAL_WARNING -> "No local warning found"
                        UrlRisk.REVIEW -> "Review this address"
                        UrlRisk.HIGH_RISK -> "High-risk pattern detected"
                        UrlRisk.INVALID -> "Address could not be checked"
                    }
                    Text(heading, style = MaterialTheme.typography.titleMedium)
                    Text(assessment.explanation)
                    assessment.normalizedUrl?.let { Text("Normalized: " + it, style = MaterialTheme.typography.bodySmall) }
                    assessment.findings.forEach { finding ->
                        Text("• " + finding.title + ": " + finding.detail, style = MaterialTheme.typography.bodySmall)
                    }
                }
                Text(
                    if (activeThreatFeed == null)
                        "No verified reputation feed is active. No-warning is not a safety guarantee."
                    else
                        "URL checks also compare the hostname with the currently verified signed threat feed. No-warning is not a safety guarantee.",
                    style = MaterialTheme.typography.bodySmall
                )
            }
        }
        Card {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Signed threat intelligence", style = MaterialTheme.typography.titleLarge)
                Text(feedStatus, style = MaterialTheme.typography.bodySmall)
                activeThreatFeed?.let { feed ->
                    Text("Active feed: v${feed.version} • ${feed.blockedDomains.size} domains")
                    Text("Expires: ${feed.expiresAtEpochSeconds} (UTC epoch seconds)", style = MaterialTheme.typography.bodySmall)
                }
                Button(
                    onClick = {
                        val key = feedPublicKey
                        if (key != null && !feedUpdating && BuildConfig.THREAT_FEED_URL.isNotBlank()) {
                            feedUpdating = true
                            scope.launch {
                                try {
                                    val updated = withContext(Dispatchers.IO) {
                                        feedRepository.update(
                                            BuildConfig.THREAT_FEED_URL,
                                            key,
                                            System.currentTimeMillis() / 1000L
                                        )
                                    }
                                    activeThreatFeed = updated
                                    feedStatus = "Verified and activated feed v${updated.version} • ${updated.blockedDomains.size} domains."
                                } catch (t: Exception) {
                                    feedStatus = "Update did not complete; the new feed was not activated: " +
                                        (t.message ?: "unknown update error")
                                } finally {
                                    feedUpdating = false
                                }
                            }
                        }
                    },
                    enabled = feedPublicKey != null && feedConfigurationError == null && !feedUpdating,
                    modifier = Modifier.fillMaxWidth()
                ) { Text(if (feedUpdating) "Updating signed feed…" else "Update threat intelligence") }
                if (feedConfigurationError != null) {
                    Text("Configuration required before online updates can run. The app will not trust a key or feed supplied by the server.", style = MaterialTheme.typography.bodySmall)
                }
            }
        }
        Card {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                    Text("Recent security checks", style = MaterialTheme.typography.titleLarge)
                    TextButton(
                        onClick = {
                            scope.launch {
                                val cleared = runCatching { withContext(Dispatchers.IO) { historyStore.clear() } }.isSuccess
                                if (cleared) scanHistory = emptyList()
                            }
                        },
                        enabled = scanHistory.isNotEmpty()
                    ) { Text("Clear") }
                }
                Text("Stored locally on this device. Keeps up to 50 recent results; URLs are reduced to hostnames and file paths/content are not stored.",
                    style = MaterialTheme.typography.bodySmall)
                if (scanHistory.isEmpty()) {
                    Text("No saved scan results yet.", style = MaterialTheme.typography.bodySmall)
                } else {
                    scanHistory.take(12).forEach { entry ->
                        HorizontalDivider()
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                            Text(entry.category.replace('_', ' '), style = MaterialTheme.typography.labelLarge)
                            Text(entry.verdict, style = MaterialTheme.typography.labelLarge,
                                color = when (entry.verdict) {
                                    "HIGH" -> MaterialTheme.colorScheme.error
                                    "REVIEW", "INCOMPLETE" -> MaterialTheme.colorScheme.tertiary
                                    else -> MaterialTheme.colorScheme.primary
                                })
                        }
                        Text(entry.summary, style = MaterialTheme.typography.bodySmall)
                        Text(DateFormat.getDateTimeInstance().format(Date(entry.timestampEpochMillis)),
                            style = MaterialTheme.typography.labelSmall)
                    }
                }
            }
        }
        if (scanning) CircularProgressIndicator()
        error?.let { Text("Scan error: " + it, color = MaterialTheme.colorScheme.error) }
        if (scanned) {
            Text(apps.size.toString() + " apps inspected", style = MaterialTheme.typography.titleMedium)
            appScanSummary?.let { summary ->
                Text(
                    "Completed: " + DateFormat.getDateTimeInstance().format(Date(summary.completedAtEpochMillis)),
                    style = MaterialTheme.typography.bodySmall
                )
                Text(
                    "Android returned ${summary.packageCount} packages • signer metadata unavailable: ${summary.signerMetadataUnavailableCount} • accessibility status unavailable: ${summary.accessibilityStatusUnavailableCount} • special-access status unknown: ${summary.specialAccessStatusUnknownCount}",
                    style = MaterialTheme.typography.bodySmall
                )
                Text(
                    "These counts describe metadata visibility, not malicious apps. Android may withhold some fields or package visibility.",
                    style = MaterialTheme.typography.bodySmall
                )
            }
            Text("Scores include granted runtime permissions and conservatively include unknown or special-access capabilities; denied runtime permissions are excluded. Scores are review indicators, not malware verdicts.")
            LazyColumn(
                modifier = Modifier.heightIn(max = 360.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                items(apps, key = { it.packageName }) { app -> AppResultCard(app) }
            }
        } else {
            Text("No scan has been run yet.")
        }
    }
}

@Composable
private fun AppResultCard(app: InstalledApp) {
    val context = LocalContext.current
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
            Text("Version: " + app.versionName + " • " + (if (app.isSystemApp) "System" else "User") + " app")
            Text("Installer: " + (app.installingPackageName ?: "Not reported by Android"), style = MaterialTheme.typography.bodySmall)
            if (app.initiatingPackageName != null && app.initiatingPackageName != app.installingPackageName) {
                Text("Initiating source: " + app.initiatingPackageName, style = MaterialTheme.typography.bodySmall)
            }
            Text(
                "First installed: " + DateFormat.getDateInstance().format(Date(app.firstInstallTime)) +
                    " • Last updated: " + DateFormat.getDateInstance().format(Date(app.lastUpdateTime)),
                style = MaterialTheme.typography.bodySmall
            )
            OutlinedButton(
                onClick = {
                    runCatching {
                        context.startActivity(
                            Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                                data = Uri.fromParts("package", app.packageName, null)
                            }
                        )
                    }
                },
                modifier = Modifier.fillMaxWidth()
            ) { Text("Open Android app settings") }
            Text("Sensitive permission and capability indicators: " + app.risk.indicators.size)
            Text(
                when (app.accessibilityServiceEnabled) {
                    true -> "Enabled accessibility service: review required (not a malware verdict)"
                    false -> "Enabled accessibility service: none detected"
                    null -> "Enabled accessibility service: status unavailable"
                },
                style = MaterialTheme.typography.bodySmall
            )
            app.risk.indicators.take(4).forEach {
                Text("• " + it, style = MaterialTheme.typography.bodySmall)
            }
            if (app.risk.recommendations.isNotEmpty()) {
                Text("Suggested checks", style = MaterialTheme.typography.titleSmall)
                app.risk.recommendations.forEach {
                    Text("• " + it, style = MaterialTheme.typography.bodySmall)
                }
            }
            if (app.permissionAssessments.isNotEmpty()) {
                Text("Permission status", style = MaterialTheme.typography.titleSmall)
                app.permissionAssessments.forEach { assessment ->
                    val status = when (assessment.grantState) {
                        PermissionGrantState.GRANTED -> "granted"
                        PermissionGrantState.NOT_GRANTED -> "not granted"
                        PermissionGrantState.SPECIAL_ACCESS_ALLOWED -> "special access allowed (AppOps)"
                        PermissionGrantState.SPECIAL_ACCESS_NOT_ALLOWED -> "special access not allowed (AppOps)"
                        PermissionGrantState.SPECIAL_ACCESS_UNKNOWN -> "special access status unknown (AppOps)"
                        PermissionGrantState.UNKNOWN -> "grant status unavailable"
                    }
                    Text("• " + assessment.label + ": " + status, style = MaterialTheme.typography.bodySmall)
                }
            }
            if (!app.signerMetadataAvailable) {
                Text("Signing-certificate metadata unavailable — publisher identity could not be assessed.", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
            }
            if (app.signerCertificatesSha256.isNotEmpty()) {
                Text("Current signing certificate SHA-256", style = MaterialTheme.typography.titleSmall)
                app.signerCertificatesSha256.forEachIndexed { index, fingerprint ->
                    Text("Signer ${index + 1}: $fingerprint", style = MaterialTheme.typography.labelSmall)
                }
            }
            if (app.signerHistorySha256.isNotEmpty()) {
                Text("Signing certificate rotation history", style = MaterialTheme.typography.titleSmall)
                app.signerHistorySha256.forEachIndexed { index, fingerprint ->
                    Text("Historical signer ${index + 1}: $fingerprint", style = MaterialTheme.typography.labelSmall)
                }
            }
        }
    }
}
