plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

val shieldGuardFeedUrl = providers.gradleProperty("shieldguardThreatFeedUrl")
    .orElse(providers.environmentVariable("SHIELDGUARD_THREAT_FEED_URL"))
    .getOrElse("")
val shieldGuardFeedPublicKey = providers.gradleProperty("shieldguardThreatFeedPublicKey")
    .orElse(providers.environmentVariable("SHIELDGUARD_THREAT_FEED_PUBLIC_KEY"))
    .getOrElse("")
fun buildConfigString(value: String): String =
    "\"" + value.replace("\\", "\\\\").replace("\"", "\\\"") + "\""

android {
    namespace = "com.shieldguard.app"
    compileSdk = 37
    compileSdkMinor = 2
    defaultConfig {
        applicationId = "com.shieldguard.app"
        minSdk = 26
        targetSdk = 36
        versionCode = 1
        versionName = "0.1.0"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }
    flavorDimensions += "network"
    productFlavors {
        create("offline") {
            dimension = "network"
            buildConfigField("boolean", "HYBRID_UPDATES_AVAILABLE", "false")
            buildConfigField("String", "THREAT_FEED_URL", buildConfigString(""))
            buildConfigField("String", "THREAT_FEED_PUBLIC_KEY_BASE64", buildConfigString(""))
        }
        create("hybrid") {
            dimension = "network"
            buildConfigField("boolean", "HYBRID_UPDATES_AVAILABLE", "true")
            buildConfigField("String", "THREAT_FEED_URL", buildConfigString(shieldGuardFeedUrl))
            buildConfigField("String", "THREAT_FEED_PUBLIC_KEY_BASE64", buildConfigString(shieldGuardFeedPublicKey))
        }
    }
    buildFeatures { compose = true; buildConfig = true }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

tasks.named<org.cyclonedx.gradle.CyclonedxDirectTask>("cyclonedxDirectBom") {
    // Generate the SBOM from the actual shipped release variants only.
    // Full-match patterns intentionally exclude debug and test configurations.
    includeConfigs = listOf(
        "^offlineReleaseRuntimeClasspath$",
        "^hybridReleaseRuntimeClasspath$"
    )
    failOnUnresolvedDependencies = true
}

dependencies {
    val composeBom = platform("androidx.compose:compose-bom:2026.12.00")
    implementation(composeBom)
    implementation("androidx.activity:activity-compose:1.13.1")
    implementation("androidx.compose.material3:material3")
    implementation("com.android.tools.build:apksig:9.5.3")
    implementation("com.squareup.okhttp3:okhttp:5.5.1")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-tooling-preview")
    debugImplementation("androidx.compose.ui:ui-tooling")
    testImplementation("junit:junit:4.13.2")
    androidTestImplementation("androidx.test:runner:1.7.0")
    androidTestImplementation("androidx.test.ext:junit:1.3.0")
}
