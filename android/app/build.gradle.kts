plugins {
    id("com.android.application")
}

val repoRoot = rootProject.projectDir.parentFile
val backendAssetsDir = layout.buildDirectory.dir("generated/backend-assets")

// Cross-compile the Go backend for Termux (linux/arm64 + linux/amd64) and
// package it into the APK assets. The Android app exports the matching binary
// to shared Downloads for Termux to copy and run locally.
val buildBackendBinaries by tasks.registering(Exec::class) {
    workingDir = repoRoot
    commandLine(
        "bash", "scripts/build-android-backend.sh",
        backendAssetsDir.get().asFile.resolve("backend").absolutePath,
    )
    environment("CGO_ENABLED", "0")
}

val syncTermuxScripts by tasks.registering(Copy::class) {
    from(repoRoot.resolve("deploy/termux")) {
        include("*.sh")
    }
    into(backendAssetsDir.map { it.dir("termux") })
}

val prepareBackendAssets by tasks.registering {
    dependsOn(buildBackendBinaries, syncTermuxScripts)
}

android {
    namespace = "com.dhinesh2411.valari"
    compileSdk {
        version = release(37) {
            minorApiLevel = 1
        }
    }

    defaultConfig {
        applicationId = "com.dhinesh2411.valari"
        minSdk = 26
        // Target 34 deliberately: this is a sideloaded companion client and does not
        // need Android 15's forced edge-to-edge behavior; the WebView takes the full view.
        targetSdk = 34
        versionCode = 2
        versionName = "2.6.0"
    }

    buildTypes {
        debug {
            isMinifyEnabled = false
        }
        release {
            // Signed with the local debug key so `assembleRelease` produces an
            // installable APK out of the box. Replace with your own keystore before
            // distributing (see android/README.md).
            signingConfig = signingConfigs.getByName("debug")
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        buildConfig = true
    }

    sourceSets.getByName("main") {
        assets.srcDir(backendAssetsDir.get().asFile)
    }

    lint {
        abortOnError = false
        checkDependencies = false
        disable += setOf("GradleDependency", "NewerVersionAvailable", "AndroidGradlePluginVersion")
    }

    testOptions {
        unitTests.isReturnDefaultValues = true
    }
}

dependencies {
    testImplementation("junit:junit:4.13.2")
}

tasks.named("preBuild") {
    dependsOn(prepareBackendAssets)
}
