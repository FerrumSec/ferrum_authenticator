# Ferrum Authenticator — Android shell

Sprint S0 scaffold. This module proves the UniFFI call from Kotlin into the compiled
`ferrum_ffi` Rust core works end-to-end on a real device/emulator — it is **not** one of the
PRD's nine real screens (those land in S3+ and must come from the Quar Animator design source,
per the `quar-design-source` skill).

## Toolchain versions

| Tool | Version | Why |
| --- | --- | --- |
| Gradle (wrapper) | 8.9 | Minimum/recommended Gradle for AGP 8.6.0. The `~/gradle/gradle-9.9.3` install on this machine is a *bootstrap* tool only, used once to run `gradle wrapper --gradle-version 8.9` and generate `gradlew`; it is not itself used to build this project. |
| Android Gradle Plugin | 8.6.0 | Current stable AGP that supports `compileSdk`/`targetSdk` 34 and JDK 17, paired with Gradle 8.9 per AGP's documented compatibility. |
| Kotlin | 1.9.24 | Paired with Compose compiler extension `1.5.14` per the JetBrains Kotlin↔Compose-compiler compatibility map. |
| JDK | 17 (Temurin 17.0.21.1) | Required by AGP 8.x. |
| compileSdk / targetSdk | 34 | Per the task brief — not chasing the PRD's eventual API 36 target this sprint. |
| minSdk | 30 | Android 11, the PRD's platform floor (D4, re-decided 2026-12-11). The unlock prompt binds one Keystore key to "strong biometric or device credential" with a `CryptoObject`; `androidx.biometric` supports that combination only from API 30, so on Android 9–10 the app could not be set up or unlocked at all. |

All of the above are declared in `build.gradle.kts` (root) and `app/build.gradle.kts`; the pinned
Gradle version lives in `gradle/wrapper/gradle-wrapper.properties`.

## Native library: cargo-ndk is wired into the Gradle build, not a manual step

`app/build.gradle.kts` defines a `cargoNdkBuildFfi` task that runs:

```sh
cargo ndk -t x86_64 -t arm64-v8a -o app/src/main/jniLibs build -p ferrum-ffi --release
```

from `core/`, and `preBuild` depends on it — so `./gradlew build` (or any other build/test task)
reproduces `app/src/main/jniLibs/{x86_64,arm64-v8a}/libferrum_ffi.so` from the `core/ffi` Rust
source automatically; nothing native is committed to the repo (see `.gitignore`). The task is kept
cheap on repeat runs because `cargo` itself is incremental; Gradle also short-circuits it via
`outputs.upToDateWhen` once both `.so` files exist.

The core is always built with the **release** profile, for every build variant — debug APKs
included. A debug-profile core is about 100 MB per ABI and runs the export/import key derivation
(Argon2id) roughly 21x slower; nothing in the shell needs it. The profile is declared as a task
input (`cargoProfile`), so Gradle re-runs the task when it changes even though the `.so` files
already exist. If you only want to rebuild the Kotlin side against the `.so` files you already
have, exclude the native step: `./gradlew assembleDebug -x cargoNdkBuildFfi`.

This requires `cargo`, `cargo-ndk`, and the Android NDK to be installed and discoverable:
- `cargo`/`cargo-ndk` on `PATH` (the task also explicitly prepends `~/.cargo/bin`).
- `ANDROID_NDK_HOME` set, or the NDK present at `$ANDROID_HOME/ndk/27.2.12479018` (the task falls
  back to that path if `ANDROID_NDK_HOME` isn't set).

### Manual fallback (only needed if the Gradle task can't run, e.g. no NDK/cargo-ndk installed)

```sh
cd core
ANDROID_NDK_HOME=/path/to/ndk cargo ndk -t x86_64 -t arm64-v8a \
    -o ../android/app/src/main/jniLibs \
    build -p ferrum-ffi --release
```

Then build/test with Gradle as normal; the Gradle task will see the `.so` files already present
and report `UP-TO-DATE`.

## UniFFI Kotlin bindings

The UniFFI-generated bindings are already committed at
`app/src/main/kotlin/generated/uniffi/ferrum_ffi/ferrum_ffi.kt` (package `uniffi.ferrum_ffi`,
UniFFI 0.33, library mode). They're picked up automatically as part of the `app` module's default
Kotlin source set (`src/main/kotlin`) — no extra `sourceSets` wiring needed. They call into the
native library through JNA, so `net.java.dev.jna:jna:5.14.0@aar` is declared as an `implementation`
dependency in `app/build.gradle.kts`.

Regenerate the bindings from `core/generate-bindings.sh` after any change to `ffi`'s exported
interface; this module doesn't regenerate them itself.

## Building and testing

```sh
export JAVA_HOME="$(/usr/libexec/java_home)"
export ANDROID_HOME=/usr/local/share/android-commandlinetools   # or wherever the SDK lives
cd android

./gradlew assembleDebug              # builds the APK, cross-compiling the native lib first
./gradlew connectedDebugAndroidTest  # runs the instrumented test on a connected device/emulator
```

`connectedDebugAndroidTest` requires a running device/emulator (`adb devices` should show one).

**Never run a `connected…AndroidTest` task with a real phone attached.** Gradle runs it on every
device `adb devices` lists and uninstalls the app from each afterwards, and several tests write to
the production vault path — on a phone in real use that destroys the vault, and there is no backup
to restore it from (this happened on 2026-12-11). Unplug the phone, or pin the run to the emulator
with `ANDROID_SERIAL=emulator-5554 ./gradlew connectedDebugAndroidTest`, after checking with
`adb devices` that the serial is the emulator's. To put a build on a real phone use
`adb -s <serial> install -r <apk>`, which keeps the app's data.

It installs the debug APK and test APK and runs
`com.ferrumsec.authenticator.FerrumVersionInstrumentedTest#ferrumVersion_returnsNonEmptySemverString`
on-device — this is the test that actually proves the JNI call works, not just that Kotlin
compiles against the binding's generated type signature.

## Invariant notes (I1, I3, I6)

- **I1** — `AndroidManifest.xml` requests no permissions. Check the *merged* manifest after any
  dependency change, not just this file:
  `app/build/intermediates/merged_manifests/debug/processDebugManifest/AndroidManifest.xml`
  should have no `<uses-permission android:name="android.permission.INTERNET" />`.
- **I3** — this module contains no crypto and no parsing of untrusted input; the one Kotlin call
  it makes (`ferrumVersion()`) is synchronous, side-effect-free, and goes straight through UniFFI
  into Rust.
- **I6** — dependencies are limited to AndroidX core/activity/Compose, JNA (required by UniFFI's
  Kotlin bindings), and AndroidX Test for the instrumented test. No analytics, crash reporting, ads,
  or Firebase/Play Services.

## What's deliberately not here yet

No navigation stack, no settings, no onboarding, no app lock, no CameraX/QR scanning, no clipboard
handling, no `FLAG_SECURE`. Those are S2–S4 concerns per `docs/SPRINTPLAN.md` and depend on screens
and assets this sprint doesn't build.
