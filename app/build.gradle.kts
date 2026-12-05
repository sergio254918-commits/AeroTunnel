plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.kotlin.serialization)
}

if (file("google-services.json").exists()) {
    apply(plugin = "com.google.gms.google-services")
}

android {
    namespace = "com.aerotunnel.app"
    compileSdk {
        version = release(37)
    }

    defaultConfig {
        applicationId = "com.aerotunnel.app"
        minSdk = 26
        targetSdk = 37
        versionCode = 1
        versionName = "1.0"

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    signingConfigs {
        val ksPath = System.getenv("AERO_KEYSTORE_PATH")
        val ksPass = System.getenv("AERO_KEYSTORE_PASSWORD")
        val ksAlias = System.getenv("AERO_KEY_ALIAS")
        val keyPass = System.getenv("AERO_KEY_PASSWORD")
        if (!ksPath.isNullOrBlank() && !ksPass.isNullOrBlank() && !ksAlias.isNullOrBlank() && !keyPass.isNullOrBlank()) {
            val ksFile = file(ksPath)
            if (ksFile.exists()) {
                create("release") {
                    storeFile = ksFile
                    storePassword = ksPass
                    keyAlias = ksAlias
                    keyPassword = keyPass
                }
            }
        }
    }

    buildTypes {
        release {
            signingConfig = signingConfigs.findByName("release")
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "src/main/keepRules/rules.keep"
            )
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }
    buildFeatures {
        compose = true
    }
    packaging {
        jniLibs {
            useLegacyPackaging = true
        }
    }

    val isBundleTask = gradle.startParameter.taskNames.any { it.contains("bundle", ignoreCase = true) }
    splits {
        abi {
            isEnable = !isBundleTask
            reset()
            include("armeabi-v7a", "arm64-v8a", "x86_64")
            isUniversalApk = true
        }
    }

    if (project.findProperty("stripXrayGeoAssets")?.toString()?.equals("true", ignoreCase = true) == true) {
        androidResources {
            ignoreAssetsPattern = "!geoip.dat:!geosite.dat:!geoip-only-cn-private.dat"
        }
    }
}

dependencies {
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.ui.graphics)
    implementation(libs.androidx.compose.ui.tooling.preview)
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    implementation(libs.androidx.lifecycle.viewmodel.ktx)
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    implementation(libs.kotlinx.serialization.json)
    testImplementation(libs.junit)
    androidTestImplementation(platform(libs.androidx.compose.bom))
    androidTestImplementation(libs.androidx.compose.ui.test.junit4)
    androidTestImplementation(libs.androidx.espresso.core)
    androidTestImplementation(libs.androidx.junit)
    debugImplementation(libs.androidx.compose.ui.test.manifest)
    debugImplementation(libs.androidx.compose.ui.tooling)

    // Firebase BoM (gestiona las versiones compatibles automáticamente)
    implementation(platform("com.google.firebase:firebase-bom:33.9.0"))

    // Analytics y Firestore (Base de datos)
    implementation("com.google.firebase:firebase-analytics")
    implementation("com.google.firebase:firebase-firestore")

    // Motores reales de túnel: Xray-core (VMess/VLESS/Trojan/WS/HTTPUpgrade/gRPC) + SSH (JSch)
    implementation(files("libs/libv2ray.aar"))
    implementation("com.github.mwiede:jsch:2.28.8")
}