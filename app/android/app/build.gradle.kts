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

// Adds x86_64 to a debug build, for the Android emulator
// (.github/workflows/android-emulator.yml). A release build refuses it.
val isEmulatorBuild: Boolean = System.getenv("PYXIS_ANDROID_EMULATOR") == "1"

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
            // Flutter's plugin has put all its ABIs in here by now. With them
            // the app would install on devices that it has no Rust library for.
            abiFilters.clear()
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
            // Many Android TV boxes (including Google TV Streamer & Chromecast w/ Google TV)
            // run 32-bit armeabi-v7a userspace even on 64-bit SoCs.
            ndk {
                abiFilters += listOf("armeabi-v7a")
            }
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
            if (isEmulatorBuild) {
                ndk {
                    abiFilters += listOf("x86_64")
                }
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

// Compile Rust pyxis-ffi for Android via cargo-ndk before packaging JNI libs.
// Phone and TV write into flavor-isolated jniLibs directories so phone APKs
// (`dev.pyxis.app`) NEVER package TV's `remote-direct` networking symbols.
val pyxisWorkspaceDir = rootProject.projectDir.parentFile.parentFile
val phoneJniLibsDir = file("src/phone/jniLibs")
val tvJniLibsDir = file("src/tv/jniLibs")
// Not in src/: an x86_64 library left there would get into the next APK.
fun emulatorJniLibsDir(flavor: String) =
    layout.buildDirectory.dir("pyxis-emulator/$flavor/jniLibs").get().asFile
if (isEmulatorBuild) {
    for (flavor in listOf("phone", "tv")) {
        android.sourceSets.maybeCreate("${flavor}Debug").jniLibs.srcDir(emulatorJniLibsDir(flavor))
    }
}

fun registerRustBuildTask(
    taskName: String,
    release: Boolean,
    tv: Boolean,
) = tasks.register<Exec>(taskName) {
    if (isEmulatorBuild && release) {
        doFirst {
            throw GradleException("PYXIS_ANDROID_EMULATOR=1 is only for debug builds.")
        }
    }
    workingDir = pyxisWorkspaceDir
    val outDir = when {
        isEmulatorBuild -> emulatorJniLibsDir(if (tv) "tv" else "phone")
        tv -> tvJniLibsDir
        else -> phoneJniLibsDir
    }
    val args = mutableListOf(
        "cargo", "ndk",
        "-t", if (isEmulatorBuild) "x86_64" else "arm64-v8a",
    )
    if (tv && !isEmulatorBuild) {
        args.add("-t")
        args.add("armeabi-v7a")
    }
    args.addAll(
        listOf(
            "-o", outDir.absolutePath,
            "build",
            "-p", "pyxis-ffi",
        ),
    )
    if (release) args.add("--release")
    val features = mutableListOf<String>()
    if (tv) {
        features.add("remote-direct")
        features.add("android-tv")
    }
    if (isPlayStoreBuild) {
        features.add("play-store")
    }
    if (features.isNotEmpty()) {
        args.add("--features")
        args.add(features.joinToString(","))
    }
    commandLine(args)
}

val buildRustPhoneDebug = registerRustBuildTask("buildPyxisRustPhoneDebug", release = false, tv = false)
val buildRustPhoneRelease = registerRustBuildTask("buildPyxisRustPhoneRelease", release = true, tv = false)
val buildRustTvDebug = registerRustBuildTask("buildPyxisRustTvDebug", release = false, tv = true)
val buildRustTvRelease = registerRustBuildTask("buildPyxisRustTvRelease", release = true, tv = true)

tasks.matching {
    it.name.startsWith("mergePhone") &&
        it.name.endsWith("JniLibFolders") &&
        it.name.contains("Debug")
}.configureEach {
    dependsOn(buildRustPhoneDebug)
}
tasks.matching {
    it.name.startsWith("mergePhone") &&
        it.name.endsWith("JniLibFolders") &&
        (it.name.contains("Profile") || it.name.contains("Release"))
}.configureEach {
    dependsOn(buildRustPhoneRelease)
}
tasks.matching {
    it.name.startsWith("mergeTv") &&
        it.name.endsWith("JniLibFolders") &&
        it.name.contains("Debug")
}.configureEach {
    dependsOn(buildRustTvDebug)
}
tasks.matching {
    it.name.startsWith("mergeTv") &&
        it.name.endsWith("JniLibFolders") &&
        (it.name.contains("Profile") || it.name.contains("Release"))
}.configureEach {
    dependsOn(buildRustTvRelease)
}
