import org.cyclonedx.gradle.CyclonedxDirectTask

plugins {
    id("com.android.application") version "9.5.3" apply false
    id("org.jetbrains.kotlin.plugin.compose") version "2.5.0" apply false
    id("org.cyclonedx.bom") version "3.6.1"
}

// Inventory actual Gradle-resolved dependencies, including transitive app/test modules
// and build plugin classpaths. Do not publish a partial SBOM if any dependency is unresolved.
allprojects {
    tasks.named<CyclonedxDirectTask>("cyclonedxDirectBom") {
        includeBuildEnvironment = true
        failOnUnresolvedDependencies = true
    }
}
