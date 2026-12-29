plugins {
    id("com.android.application") version "9.5.3" apply false
    id("org.jetbrains.kotlin.plugin.compose") version "2.5.0" apply false
    id("org.cyclonedx.bom") version "3.6.1"
}

// Stable project coordinates keep generated SBOM metadata attributable.
allprojects {
    group = "com.malwaremoat"
    version = "0.1.0"
}
