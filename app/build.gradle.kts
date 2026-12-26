plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

import org.cyclonedx.gradle.CyclonedxDirectTask

android {
    namespace = "com.shieldguard.app"
    compileSdk = 37
    compileSdkMinor = 1
    defaultConfig {
        applicationId = "com.shieldguard.app"
        minSdk = 26
        targetSdk = 36
        versionCode = 1
        versionName = "0.1.0"
    }
    flavorDimensions += "network"
    productFlavors {
        create("offline") {
            dimension = "network"
            buildConfigField("boolean", "HYBRID_UPDATES_AVAILABLE", "false")
        }
        create("hybrid") {
            dimension = "network"
            buildConfigField("boolean", "HYBRID_UPDATES_AVAILABLE", "true")
        }
    }
    buildFeatures { compose = true; buildConfig = true }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

tasks.named<CyclonedxDirectTask>("cyclonedxDirectBom") {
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
    implementation("androidx.activity:activity-compose:1.13.0")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-tooling-preview")
    debugImplementation("androidx.compose.ui:ui-tooling")
    testImplementation("junit:junit:4.13.2")
}
