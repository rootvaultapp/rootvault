import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

// The version of the verifier's Kotlin part must match the Rust crate in Cargo.lock.
val verifierVersion = "0.2.0"
val lock = rootProject.file("../Cargo.lock").readText()
check(Regex("name = \"rustls-platform-verifier-android\"\\nversion = \"$verifierVersion\"").containsMatchIn(lock)) {
    "rustls-platform-verifier-android in Cargo.lock is not $verifierVersion: update app/build.gradle.kts"
}

// Release signing: a key outside the repository, described by
// $ROOTVAULT_ANDROID_TOOLS/signing.properties (default ~/.local/share/rootvault-android).
val signing = Properties().apply {
    val dir = System.getenv("ROOTVAULT_ANDROID_TOOLS") ?: "${System.getProperty("user.home")}/.local/share/rootvault-android"
    val f = file("$dir/signing.properties")
    if (f.exists()) f.inputStream().use { load(it) }
}

if (providers.gradleProperty("rootvault.requireReleaseSigning").isPresent) {
    check(listOf("storeFile", "storePassword", "keyAlias", "keyPassword").all { !signing.getProperty(it).isNullOrBlank() }) {
        "This build requires release signing configured in ROOTVAULT_ANDROID_TOOLS/signing.properties."
    }
}

android {
    namespace = "io.github.rootvaultapp.rootvault"
    compileSdk = 37

    defaultConfig {
        applicationId = "io.github.rootvaultapp.rootvault"
        minSdk = 30
        targetSdk = 36
        // tools/release/android.sh passes a rising versionCode (the build number) so
        // F-Droid sees each published build as an update; plain builds stay at 1.
        versionCode = (findProperty("rootvault.versionCode") as String?)?.toInt() ?: 1
        versionName = (findProperty("rootvault.versionName") as String?) ?: "0.1.0"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    signingConfigs {
        if (signing.isNotEmpty()) {
            create("release") {
                storeFile = file(signing.getProperty("storeFile"))
                storePassword = signing.getProperty("storePassword")
                keyAlias = signing.getProperty("keyAlias")
                keyPassword = signing.getProperty("keyPassword")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            signingConfig = signingConfigs.findByName("release")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        compose = true
    }

    // One APK per ABI (arm64 for phones, x86_64 for the emulator) plus a universal one.
    splits {
        abi {
            isEnable = true
            reset()
            include("arm64-v8a", "x86_64")
            isUniversalApk = true
        }
    }

    packaging {
        jniLibs.useLegacyPackaging = false
    }
}

// Build the Rust core and its Kotlin bindings before compiling (android/build-rust.sh).
val buildRust by tasks.registering(Exec::class) {
    description = "Builds librootvault_ffi.so and the UniFFI Kotlin bindings"
    workingDir = rootProject.projectDir
    commandLine("sh", "build-rust.sh", "release")
    onlyIf { System.getenv("ROOTVAULT_SKIP_RUST") == null }
}
tasks.named("preBuild") { dependsOn(buildRust) }

dependencies {
    val composeBom = platform("androidx.compose:compose-bom:2026.08.00")
    implementation(composeBom)
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-tooling-preview")
    debugImplementation("androidx.compose.ui:ui-tooling")
    implementation("androidx.activity:activity-compose:1.12.4")
    implementation("androidx.core:core-ktx:1.19.0")
    implementation("androidx.fragment:fragment-ktx:1.9.0")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.10.0")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.10.0")
    implementation("androidx.lifecycle:lifecycle-process:2.10.0")
    implementation("androidx.biometric:biometric:1.1.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")
    implementation("net.java.dev.jna:jna:5.19.0@aar")
    implementation("org.rustls:rustls-platform-verifier:$verifierVersion")
    // QR codes of one-time-code setups: CameraX for the preview, ZXing (offline, no
    // telemetry) to decode.
    implementation("androidx.camera:camera-camera2:1.6.1")
    implementation("androidx.camera:camera-lifecycle:1.6.1")
    implementation("androidx.camera:camera-view:1.6.1")
    implementation("com.google.zxing:core:3.5.3")

    testImplementation("junit:junit:4.13.2")
    androidTestImplementation("androidx.test.ext:junit:1.3.0")
    androidTestImplementation("androidx.test:runner:1.7.0")
}
