plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

// --- cargo-ndk cross-compile step (I1/I3: the shell never implements crypto/parsing itself;
// this just builds the Rust `ferrum-ffi` cdylib from `core/` and drops it where Android's
// `jniLibs` convention expects it, so `./gradlew build` alone reproduces the native lib from
// source without a separate manual step). See android/README.md for the rationale and the
// manual-fallback command if this task ever needs to be run outside Gradle. ---
val coreDir = rootProject.projectDir.resolve("../core").canonicalFile
val jniLibsDir = projectDir.resolve("src/main/jniLibs")
// Android NDK bundled by the SDK manager at the path given in local environment setup.
val ndkHome = (System.getenv("ANDROID_NDK_HOME")
    ?: file("${System.getenv("ANDROID_HOME")}/ndk/27.2.12479018").takeIf { it.exists() }?.path
    ?: "")

// Always the optimised core, for every build variant (one `jniLibs` output serves them all). A
// debug-profile core is not a smaller, friendlier version of the same thing: it is ~100 MB per
// ABI with debug info, and its Argon2id — the export/import key derivation — measured about 21x
// slower, which is the difference between a pause and a hang on a phone. Nothing in the Android
// shell debugs into the Rust code, so there is no variant that wants it.
val cargoProfile = "release"

val cargoNdkBuildFfi = tasks.register<Exec>("cargoNdkBuildFfi") {
    description = "Cross-compiles the ferrum-ffi Rust crate for Android ABIs via cargo-ndk."
    workingDir = coreDir
    environment("ANDROID_NDK_HOME", ndkHome)
    // cargo and cargo-ndk live in ~/.cargo/bin, which is on PATH in a normal dev shell; add it
    // explicitly too so this task doesn't depend on how the Gradle daemon was launched.
    environment("PATH", "${System.getenv("HOME")}/.cargo/bin:${System.getenv("PATH")}")
    commandLine(
        "cargo", "ndk",
        "-t", "x86_64",
        "-t", "arm64-v8a",
        "-o", jniLibsDir.path,
        "build", "-p", "ferrum-ffi", "--release",
    )
    // Declared as an input so Gradle re-runs this task when the profile changes: the
    // `upToDateWhen` below only asks "do the .so files exist", and a debug-profile .so left over
    // from before this switch would otherwise satisfy it forever.
    inputs.property("cargoProfile", cargoProfile)
    inputs.dir(coreDir.resolve("ffi/src"))
    inputs.dir(coreDir.resolve("otp/src"))
    inputs.dir(coreDir.resolve("uri/src"))
    inputs.dir(coreDir.resolve("vault/src"))
    inputs.dir(coreDir.resolve("crypto/src"))
    inputs.dir(coreDir.resolve("import/src"))
    inputs.file(coreDir.resolve("Cargo.lock"))
    // The manifests are inputs too: the workspace one holds the release profile (opt-level, LTO,
    // panic strategy), and each crate's holds its features and dependencies. A change to any of
    // them changes the library without touching a source file, and used to leave the old one
    // packaged.
    inputs.file(coreDir.resolve("Cargo.toml"))
    listOf("ffi", "otp", "uri", "vault", "crypto", "import").forEach { crate ->
        inputs.file(coreDir.resolve("$crate/Cargo.toml"))
    }
    outputs.dir(jniLibsDir)
    outputs.upToDateWhen {
        jniLibsDir.resolve("x86_64/libferrum_ffi.so").exists() &&
            jniLibsDir.resolve("arm64-v8a/libferrum_ffi.so").exists()
    }
}

tasks.named("preBuild") {
    dependsOn(cargoNdkBuildFfi)
}

// FR-ST-2: "a build hash that matches the tagged commit." Read at configuration time, not baked
// in by hand — `git rev-parse --short HEAD` against this checkout, with an explicit fallback
// string (never a fabricated hash) if `git` isn't on PATH or this isn't a git checkout at all
// (e.g. a source tarball), so the About screen can say plainly "unknown" rather than lie.
val gitShortHash = providers.exec {
    workingDir = rootProject.projectDir
    commandLine("git", "rev-parse", "--short", "HEAD")
    isIgnoreExitValue = true
}.standardOutput.asText.map { it.trim() }.orElse("unknown").get()
    .ifBlank { "unknown" }

android {
    namespace = "com.ferrumsec.authenticator"
    compileSdk = 36

    defaultConfig {
        applicationId = "com.ferrumsec.authenticator"
        // Android 11. PRD D4, re-decided 2026-12-11: the unlock prompt authorises one Keystore key
        // by "strong biometric or device credential" with a CryptoObject, which androidx.biometric
        // only supports from API 30 — on Android 9–10 the app could not be set up or unlocked.
        minSdk = 30
        targetSdk = 36
        versionCode = 1
        versionName = "0.1.0"

        // About screen (FR-ST-2): BuildConfig.VERSION_NAME/VERSION_CODE already exist for free
        // from the fields above; GIT_COMMIT_HASH is the one addition, so the screen never
        // hardcodes or fakes either value.
        buildConfigField("String", "GIT_COMMIT_HASH", "\"$gitShortHash\"")

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"

    }

    buildTypes {
        // Which ABIs are packaged is decided per build type, not in defaultConfig: the two
        // lists are added together, so anything named there would ship in release as well.
        release {
            isMinifyEnabled = false
            // What ships is 64-bit ARM only (owner's decision, 2026-12-11). x86_64 is what
            // emulators run; leaving it out also leaves out an x86_64 Chromebook. A 32-bit-only
            // ARM phone was never served: no armeabi-v7a core has ever been built.
            ndk {
                abiFilters += "arm64-v8a"
            }
        }
        debug {
            // x86_64 for the emulator and the instrumented suite, arm64-v8a for a real phone.
            ndk {
                abiFilters += listOf("x86_64", "arm64-v8a")
            }
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    composeOptions {
        kotlinCompilerExtensionVersion = "1.5.14"
    }

    packaging {
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
    }
}

dependencies {
    // UniFFI's generated Kotlin bindings call into the native lib through JNA.
    implementation("net.java.dev.jna:jna:5.14.0@aar")

    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.activity:activity-compose:1.9.2")
    implementation(platform("androidx.compose:compose-bom:2024.09.02"))
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-graphics")
    implementation("androidx.compose.material3:material3")
    // Standard Material icon set (e.g. the back-arrow glyph) — not a PRD-designed asset, so it
    // doesn't go through the Quar export pipeline like assets/icons/*.svg does.
    implementation("androidx.compose.material:material-icons-core")

    // VaultKeyStore.kt (I5): BiometricPrompt + Keystore key wrapper. biometric brings in
    // androidx.fragment transitively (BiometricPrompt requires a FragmentActivity host).
    implementation("androidx.biometric:biometric:1.1.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.8.1")

    // S3 additions ---------------------------------------------------------------------------
    // Navigation between the Onboarding/Code list/Add account/Confirm entry screens.
    implementation("androidx.navigation:navigation-compose:2.8.1")
    // The animated hero mark (assets/lottie/hero-mark.json), per quar-design-source — driven by
    // the Lottie runtime rather than reimplemented natively.
    implementation("com.airbnb.android:lottie-compose:6.5.2")
    // CameraX for Add-by-QR (FR-AC-1): camera2 pipeline + lifecycle-aware binding + PreviewView.
    implementation("androidx.camera:camera-core:1.4.2")
    implementation("androidx.camera:camera-camera2:1.4.2")
    implementation("androidx.camera:camera-lifecycle:1.4.2")
    implementation("androidx.camera:camera-view:1.4.2")
    // ZXing's decoder only (`core`, pure Java/Kotlin, no Android dependency, no Play Services) —
    // explicitly not Google ML Kit/Play Services barcode scanning, which I6 excludes.
    implementation("com.google.zxing:core:3.5.3")

    // S4 addition ------------------------------------------------------------------------------
    // ProcessLifecycleOwner (FR-LK-2 auto-lock): whole-app foreground/background signal, not a
    // per-Activity one — see AppViewModel's class doc for why that distinction matters here.
    implementation("androidx.lifecycle:lifecycle-process:2.8.6")

    androidTestImplementation("junit:junit:4.13.2")
    androidTestImplementation("androidx.test.ext:junit:1.2.1")
    androidTestImplementation("androidx.test:runner:1.6.2")
    androidTestImplementation("androidx.test:core:1.6.1")
}
