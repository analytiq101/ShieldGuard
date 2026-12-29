plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

val malwareMoatFeedUrl = providers.gradleProperty("malwaremoatThreatFeedUrl")
    .orElse(providers.environmentVariable("MALWAREMOAT_THREAT_FEED_URL"))
    .getOrElse("")
val malwareMoatFeedPublicKey = providers.gradleProperty("malwaremoatThreatFeedPublicKey")
    .orElse(providers.environmentVariable("MALWAREMOAT_THREAT_FEED_PUBLIC_KEY"))
    .getOrElse("")
fun buildConfigString(value: String): String =
    "\"" + value.replace("\\", "\\\\").replace("\"", "\\\"") + "\""

android {
    namespace = "com.malwaremoat.app"
    compileSdk = 37
    compileSdkMinor = 2
    defaultConfig {
        applicationId = "com.malwaremoat.app"
        minSdk = 26
        targetSdk = 37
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
            buildConfigField("String", "THREAT_FEED_URL", buildConfigString(malwareMoatFeedUrl))
            buildConfigField("String", "THREAT_FEED_PUBLIC_KEY_BASE64", buildConfigString(malwareMoatFeedPublicKey))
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
    androidTestImplementation(composeBom)
    implementation("androidx.activity:activity-compose:1.13.1")
    implementation("androidx.compose.material3:material3")
    implementation("com.android.tools.build:apksig:9.5.3")
    implementation("com.squareup.okhttp3:okhttp:5.5.1")
    implementation("androidx.work:work-runtime-ktx:2.12.0")
    androidTestImplementation("androidx.work:work-testing:2.12.0")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-tooling-preview")
    debugImplementation("androidx.compose.ui:ui-tooling")
    debugImplementation("androidx.compose.ui:ui-test-manifest")
    androidTestImplementation("androidx.compose.ui:ui-test-junit4")
    testImplementation("junit:junit:4.13.2")
    androidTestImplementation("androidx.test:runner:1.7.0")
    androidTestImplementation("androidx.test.ext:junit:1.3.0")
}
