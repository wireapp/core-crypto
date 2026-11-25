rootProject.name = "core-crypto-kotlin"

pluginManagement {
    repositories {
        // Experiment: the local OxiKT plugin with Kotlin/JS support.
        mavenLocal()
        gradlePluginPortal()
        google()
        mavenCentral()
    }
}

val androidEnabled = System.getenv("ANDROID_HOME") != null

include(":shared", ":jvm")

// Experiment: OxiKT's runtime with Kotlin/JS support, built from a local checkout given as
// `-PoxiktDir=...`. Its common publication needs every Kotlin/Native target's libraries, so it
// can't be published to Maven local from one machine.
providers.gradleProperty("oxiktDir").orNull?.let { oxiktDir ->
    includeBuild(oxiktDir) {
        dependencySubstitution {
            substitute(module("dev.oxikt:runtime")).using(project(":runtime"))
        }
    }
}

if (androidEnabled) {
    include(":android", ":kmp")

    // for multiplatform projects the artifact id is tied to the name
    project(":kmp").name = "core-crypto-kmp"
}
