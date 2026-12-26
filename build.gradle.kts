import org.cyclonedx.gradle.CyclonedxDirectTask

plugins {
    id("com.android.application") version "9.5.3" apply false
    id("org.jetbrains.kotlin.plugin.compose") version "2.5.0" apply false
    id("org.cyclonedx.bom") version "3.6.1"
}

// The release SBOM must describe dependencies that can ship in the APK, not
// Android Gradle Plugin, lint, test, or other build-host tooling dependencies.
// Runtime classpaths include both direct and transitive libraries for every
// offline/hybrid debug/release variant. Fail closed on unresolved artifacts.
allprojects {
    tasks.named<CyclonedxDirectTask>("cyclonedxDirectBom") {
        includeConfigs = listOf("(offline|hybrid)(Debug|Release)RuntimeClasspath")
        includeBuildEnvironment = false
        failOnUnresolvedDependencies = true
    }
}
