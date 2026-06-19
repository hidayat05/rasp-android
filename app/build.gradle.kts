plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

val buildRust by tasks.registering(Exec::class) {
    description = "Build the Rust RASP library for all Android ABIs"
    workingDir = file("${rootProject.projectDir}/rasp-core")
    commandLine("bash", "${rootProject.projectDir}/build-android.sh", "all")
}

tasks.whenTaskAdded {
    if (name.contains("preBuild")) {
        dependsOn(buildRust)
    }
}

android {
    namespace = "com.example.rasp"
    compileSdk = 37

    defaultConfig {
        applicationId = "com.example.rasp"
        minSdk = 26
        targetSdk = 37
        versionCode = 1
        versionName = "1.0"
        ndk { abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86_64", "x86") }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlin {
        compilerOptions {
            jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
        }
    }

    sourceSets {
        getByName("main") {
            jniLibs.directories += "src/main/jniLibs"
        }
    }
}

dependencies {
    implementation("androidx.appcompat:appcompat:1.7.1")
    implementation("androidx.core:core-ktx:1.19.0")
    implementation("androidx.constraintlayout:constraintlayout:2.2.1")
}
