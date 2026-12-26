import java.io.FileInputStream
import java.util.Properties

plugins {
    id("com.android.application")
    // The Flutter Gradle Plugin must be applied after the Android and Kotlin Gradle plugins.
    id("dev.flutter.flutter-gradle-plugin")
}

val keystoreProperties = Properties()
val keystorePropertiesFile = rootProject.file("key.properties")
if (keystorePropertiesFile.exists()) {
    FileInputStream(keystorePropertiesFile).use { keystoreProperties.load(it) }
}
val hasReleaseKeystore: Boolean =
    keystorePropertiesFile.exists() &&
        !keystoreProperties.getProperty("storeFile").isNullOrBlank()

val isPlayStoreBuild: Boolean =
    (project.findProperty("pyxisPlayStore")?.toString() == "true") ||
        (System.getenv("PYXIS_PLAY_STORE") == "1")

android {
    namespace = "dev.pyxis.app"
    compileSdk = 36
    ndkVersion = "28.2.13676358"

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    defaultConfig {
        applicationId = "dev.pyxis.app"
        minSdk = 24
        targetSdk = 35
        versionCode = flutter.versionCode
        versionName = flutter.versionName
        manifestPlaceholders["pyxisLegacyExternalStorage"] = (!isPlayStoreBuild).toString()
        ndk {
            abiFilters += listOf("arm64-v8a")
        }
    }

    flavorDimensions += "formFactor"
    productFlavors {
        create("phone") {
            dimension = "formFactor"
            applicationId = "dev.pyxis.app"
            isDefault = true
        }
        create("tv") {
            dimension = "formFactor"
            applicationId = "dev.pyxis.tv"
        }
    }

    sourceSets {
        getByName("main") {
            if (!isPlayStoreBuild) {
                manifest.srcFile("src/main/AndroidManifest.xml")
            }
        }
    }

    signingConfigs {
        if (hasReleaseKeystore) {
            create("release") {
                storeFile = file(keystoreProperties.getProperty("storeFile"))
                storePassword = keystoreProperties.getProperty("storePassword")
                keyAlias = keystoreProperties.getProperty("keyAlias")
                keyPassword = keystoreProperties.getProperty("keyPassword")
            }
        }
    }

    buildTypes {
        debug {
            if (!isPlayStoreBuild) {
                // Include sideload all-files permissions in non-Play-Store builds.
            }
        }
        release {
            // Use persistent local release keystore (app/android/key.properties) when present,
            // falling back to debug keys for unsigned CI/local dev builds.
            signingConfig = if (hasReleaseKeystore) {
                signingConfigs.getByName("release")
            } else {
                signingConfigs.getByName("debug")
            }
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
        }
    }
}

// Strip sideload all-files permissions manifest when building for Play Store.
if (isPlayStoreBuild) {
    android.sourceSets.getByName("release").manifest.srcFile("src/playstore/AndroidManifest.xml")
}

kotlin {
    compilerOptions {
        jvmTarget = org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17
    }
}

dependencies {
    implementation("androidx.biometric:biometric:1.1.0")
    implementation("androidx.activity:activity-ktx:1.9.3")
    implementation("androidx.fragment:fragment-ktx:1.8.5")
}

flutter {
    source = "../.."
}

// Compile Rust pyxis-ffi for Android (arm64-v8a) via cargo-ndk before packaging JNI libs.
val pyxisWorkspaceDir = rootProject.projectDir.parentFile.parentFile
val jniLibsDir = file("src/main/jniLibs")

fun registerRustBuildTask(taskName: String, release: Boolean) = tasks.register<Exec>(taskName) {
    workingDir = pyxisWorkspaceDir
    val args = mutableListOf(
        "cargo", "ndk",
        "-t", "arm64-v8a",
        "-o", jniLibsDir.absolutePath,
        "build",
        "-p", "pyxis-ffi",
    )
    if (release) args.add("--release")
    if (isPlayStoreBuild) {
        args.add("--features")
        args.add("play-store")
    }
    // Phase 2: Android TV builds will add `--features remote-direct,android-tv`
    // (combined with `play-store` when isPlayStoreBuild is true) here once those
    // Cargo features exist in crates/pyxis-ffi.
    commandLine(args)
}

val buildRustDebug = registerRustBuildTask("buildPyxisRustDebug", release = false)
val buildRustRelease = registerRustBuildTask("buildPyxisRustRelease", release = true)

tasks.matching {
    it.name.startsWith("merge") &&
        it.name.endsWith("JniLibFolders") &&
        it.name.contains("Debug")
}.configureEach {
    dependsOn(buildRustDebug)
}
tasks.matching {
    it.name.startsWith("merge") &&
        it.name.endsWith("JniLibFolders") &&
        (it.name.contains("Profile") || it.name.contains("Release"))
}.configureEach {
    dependsOn(buildRustRelease)
}
