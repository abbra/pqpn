plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

// Native library and UniFFI Kotlin bindings come from
// `contrib/ci/android-build.sh apk` (or `build` + `bindings`).
val targetDir = rootDir.resolve("../target")

android {
    namespace = "li.vda.pqpn"
    compileSdk = 35
    // The version baked into the build image (Containerfile BUILD_TOOLS).
    buildToolsVersion = "35.0.0"

    defaultConfig {
        applicationId = "li.vda.pqpn"
        // Matches ANDROID_API in contrib/android/Containerfile.
        minSdk = 26
        targetSdk = 35
        versionCode = 1
        versionName = "0.1.0"
        // 32-bit ABIs are unsupported: native-ossl 0.4 assumes 64-bit C types.
        ndk { abiFilters += listOf("arm64-v8a", "x86_64") }
    }

    // Release signing comes from the environment (see contrib/ci/android-build.sh
    // release); without PQPN_KEYSTORE the release APK is left unsigned.
    val keystore = System.getenv("PQPN_KEYSTORE")
    signingConfigs {
        if (keystore != null) {
            create("release") {
                storeFile = file(keystore)
                storePassword = System.getenv("PQPN_KEYSTORE_PASSWORD")
                keyAlias = System.getenv("PQPN_KEY_ALIAS") ?: "pqpn"
                keyPassword = System.getenv("PQPN_KEY_PASSWORD") ?: System.getenv("PQPN_KEYSTORE_PASSWORD")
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

    buildFeatures { compose = true }

    sourceSets.getByName("main") {
        jniLibs.srcDir(targetDir.resolve("android"))
        kotlin.srcDir(targetDir.resolve("android-bindings"))
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
}

dependencies {
    testImplementation("junit:junit:4.13.2")
    // UniFFI's Kotlin runtime loads the library through JNA.
    implementation("net.java.dev.jna:jna:5.14.0@aar")
    implementation(platform("androidx.compose:compose-bom:2024.10.01"))
    implementation("androidx.compose.material3:material3")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")
    // QR invite scanner (Apache-2.0, no Google Play services).
    implementation("com.journeyapps:zxing-android-embedded:4.3.0")
    implementation("androidx.activity:activity-compose:1.9.3")
}
