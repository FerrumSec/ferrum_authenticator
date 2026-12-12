# Ferrum Authenticator — Android shell

Sprint S0 scaffold. This module proves the UniFFI call from Kotlin into the compiled
`ferrum_ffi` Rust core works end-to-end on a real device/emulator — it is **not** one of the
PRD's nine real screens (those land in S3+ and must come from the Quar Animator design source,
per the `quar-design-source` skill).

## Toolchain versions

| Tool | Version | Why |
| --- | --- | --- |
| Gradle (wrapper) | 8.11.1 | The minimum (and default) Gradle for AGP 8.10. The distribution's SHA-256 is pinned in `gradle/wrapper/gradle-wrapper.properties`. The `~/gradle/gradle-9.9.3` install on this machine is a *bootstrap* tool only, used once to generate `gradlew`; it is not itself used to build this project. |
| Android Gradle Plugin | 8.10.1 | The lowest AGP line whose release notes give API 36 as its maximum supported level (8.9 stops at 35), and the last one that still runs on Gradle 8.11.1 (8.11 and later need Gradle 8.13). Deliberately not AGP 9: that line replaces the Kotlin Gradle plugin with its own built-in Kotlin, which would force the Kotlin 2 / Compose-compiler migration. |
| Kotlin | 1.9.24 | Paired with Compose compiler extension `1.5.14` per the JetBrains Kotlin↔Compose-compiler compatibility map. Unchanged by the move to AGP 8.10.1. |
| JDK | 17 (Temurin 17.0.21.1) | Required by AGP 8.x. |
| compileSdk / targetSdk | 36 | Android 16, which Google Play requires. Needs SDK Platform 36 and Build Tools 35.0.0 (AGP 8.10's default) from `sdkmanager`. At this target Android 15+ draws the app edge-to-edge and Android 16 enables predictive back: see "Edge-to-edge and back" below. |
| minSdk | 30 | Android 11, the PRD's platform floor (D4, re-decided 2026-12-11). The unlock prompt binds one Keystore key to "strong biometric or device credential" with a `CryptoObject`; `androidx.biometric` supports that combination only from API 30, so on Android 9–10 the app could not be set up or unlocked at all. |

All of the above are declared in `build.gradle.kts` (root) and `app/build.gradle.kts`; the pinned
Gradle version lives in `gradle/wrapper/gradle-wrapper.properties`.

### What ships: 64-bit ARM, 16 KB pages

The **release** build type packages `arm64-v8a` only; **debug** packages `arm64-v8a` and `x86_64`
(the emulator and the instrumented suite need the latter). The ABI lists live in `buildTypes`,
not `defaultConfig`, because the two are added together.

Every native library in the release APK must load on a device with 16 KB memory pages, which
Google Play requires of apps targeting Android 15+. Check it after any dependency change that
brings a `.so`:

```sh
APK=app/build/outputs/apk/release/app-release-unsigned.apk
unzip -l $APK | grep ' lib/'          # only lib/arm64-v8a/
unzip -o -q $APK 'lib/*' -d /tmp/apk && for f in /tmp/apk/lib/*/*.so; do
  echo "$f $($ANDROID_HOME/ndk/27.2.12479018/toolchains/llvm/prebuilt/darwin-x86_64/bin/llvm-readelf -lW $f \
    | awk '$1=="LOAD"{print $NF}' | sort -u | tr '\n' ' ')"; done   # every LOAD alignment >= 0x4000
$ANDROID_HOME/build-tools/35.0.0/zipalign -c -P 16 -v 4 $APK | tail -1
```

As of this change: `libferrum_ffi.so`, `libandroidx.graphics.path.so` and CameraX 1.4.2's
`libimage_processing_util_jni.so` / `libsurface_util_jni.so` are 0x4000; JNA 5.14.0's arm64
`libjnidispatch.so` is 0x10000. (CameraX 1.3.4's library was 0x1000, which is why CameraX moved.
JNA 5.14.0's **x86_64** `libjnidispatch.so` is still 0x1000. It is in debug builds only; a debug
build has not been tried on a 16 KB x86_64 emulator image, and should not be expected to load
there until JNA is raised.)

### Seeds in the shell: one lock point, one way to use the vault, one build check

- **Locking** is `AppViewModel.lockVault()` and nothing else. It ends the `VaultSession`
  (`VaultRepository.lock()`), which calls the core's `VaultHandle.lock()` — the only prompt wipe
  of the vault key and the seeds on Android, where dropping a reference frees nothing — on a
  thread of its own, waiting at most 50 ms for it: `lock()` blocks while a save is in the vault
  (milliseconds normally, seconds for the merge of a very large import), and the Lock screen
  must not wait for that.
- **Unlocking waits for that wipe.** A handle reads the vault file once and from then on writes
  back what it holds, so two handles on one file overwrite each other — and a session that
  `lock()` has ended can still be inside its last save. `VaultRepository.open` therefore makes
  no handle (and `deleteVaultFile` deletes nothing) until every ended session on that file, in
  the whole process (`EndingSessions`), has finished its wipe: the core's `lock()` having
  returned is the promise that the old handle will never write again. `AppViewModel.unlockVault`
  does the waiting off the main thread, before the prompt, and the Lock screen says "Finishing a
  save from before Ferrum locked…" for as long as it takes — which is normally no time at all.
  The wipe catches everything it can be thrown (a core panic arrives as UniFFI's
  `InternalException`, which is not a `RuntimeException`) and always reports that it ended, so a
  failed wipe can neither crash the app nor leave an unlock waiting.
- **The prompt is only ever asked for from an Activity that is in front.** `BiometricPrompt`
  asked of a stopped Activity does nothing at all — no prompt, no callback — and the Lock screen
  waiting for its answer stays disabled. So `AppViewModel.unlockVault` waits for a real
  `ON_RESUME` (`Lifecycle.awaitResumed`, `ResumedHost.kt`) as the last thing before it asks for
  the key, after the wait above, which is long enough for the user to have left the app. On
  their return the prompt comes up, as it does when the Lock screen first appears.
- **Using the vault** goes through `VaultRepository`: `read(whenLocked) { }` for something being
  drawn, `inSession { }` for anything that suspends. `inSession` hands a result back only if the
  session it started in is still the open one; otherwise the result is discarded (bytes are
  overwritten) and the caller gets `FfiVaultException.Locked` — the same exception the core
  throws for a call that met the lock, and the same one `requireHandle()` throws when nothing is
  open. `FfiErrorMessages.forVaultError` returns `null` for it: a locked vault is not an error
  to show.
- **`checkSeedHandling`** (a Gradle task every build runs) fails the build if a file outside its
  short list names `FfiEntryDraft`, `FfiCodeParams`, `FfiCxfExportResult` or `secretBase32` —
  generated records whose `toString()` prints the secret — or if app code calls a logging or
  saved-instance-state API. A draft travels inside `PendingDraft`, whose text form says nothing.

### Length limits on what is typed

The core limits an account's issuer and name to 255 characters, its note to 4,096 and its
secret to 1,024 (`FORMAT.md` §3a), at every way in. `FieldLimits` is the shell's side of that,
in one object, and the fields that take those texts — Manual entry's three, and the Edit form's
three on Entry detail — all go through it:

- **Nothing is ever cut to fit**, typed or pasted. A text over its limit stays in its field,
  says so underneath ("Issuer can be at most 255 characters."), and keeps Continue or Save off.
- **It counts what the core counts**: Unicode scalar values, not `String.length` (an emoji is
  one character and two UTF-16 units); for the setup key, the characters that are neither
  whitespace nor `=`, where "whitespace" is the core's list and not `Char.isWhitespace()`'s. The
  key is counted in place — no trimmed or filtered copy of a seed is made — and never decoded.
- **It checks what will be sent**, so a blank issuer or note, which goes to the core as "none",
  is never too long; and in the Edit form a field left exactly as the vault holds it is not held
  to its limit, because the core does not look at it — an account saved before the limits, with
  a longer name or note, can still be edited and that field shortened.
- A text with half an emoji in it (an unpaired surrogate, which a paste can deliver) cannot be
  handed to the core at all: the generated binding throws its own `CharacterCodingException`.
  `FieldLimits` reports that under the field too. The passphrase fields and the pasted-list
  field are not covered by it.

Where the core refuses anyway — a scanned code, a link from another app — the refusal is a
`Malformed` carrying one of four fixed texts, and `FfiErrorMessages` matches those exactly to say
which field was too long instead of "isn't a valid otpauth:// link". The payload is compared,
never shown. `LengthRefusalMessagesInstrumentedTest` drives the real core for each, so a change
of wording there fails a test here.

### Edge-to-edge and back

`MainActivity` calls `enableEdgeToEdge()` on every Android version, so there is one layout to get
right rather than one for Android 15+ (where it is enforced for this target) and another below it.
`FerrumApp` then keeps every screen inside `WindowInsets.safeDrawing` — status bar, navigation
bar, display cutout and the keyboard — in one place, and `FerrumTheme` sets the bars' icon colour
from the app's own light/dark appearance. The Activity declares `windowSoftInputMode="adjustResize"`
so the keyboard arrives as an inset. A new screen needs no inset handling of its own; it must only
not assume it starts at the top of the display. Back is left to the navigation library's
`OnBackPressedDispatcher` integration: there is no `onBackPressed` override and no key handling,
which is what Android 16's predictive back requires.

## Native library: cargo-ndk is wired into the Gradle build, not a manual step

`app/build.gradle.kts` defines a `cargoNdkBuildFfi` task that runs:

```sh
cargo ndk -t x86_64 -t arm64-v8a -o app/src/main/jniLibs build -p ferrum-ffi --release
```

from `core/`, and `preBuild` depends on it — so `./gradlew build` (or any other build/test task)
reproduces `app/src/main/jniLibs/{x86_64,arm64-v8a}/libferrum_ffi.so` from the `core/ffi` Rust
source automatically; nothing native is committed to the repo (see `.gitignore`). The task is kept
cheap on repeat runs because `cargo` itself is incremental; Gradle also short-circuits it via
`outputs.upToDateWhen` once both `.so` files exist. Its declared inputs are the crates' `src/`
directories, `Cargo.lock`, and the workspace's and each crate's `Cargo.toml` — the workspace
manifest holds the release profile, so a profile-only change rebuilds the library too.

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

The suite runs on the **`ferrum_api36`** emulator (Android 16, `google_apis` x86_64, 720x1600,
on-screen navigation bar) — the only one kept on this machine. Start it headless with

```sh
$ANDROID_HOME/emulator/emulator -avd ferrum_api36 -no-window -no-audio -no-boot-anim \
    -gpu swiftshader_indirect -no-snapshot
```

and, without Gradle's connected task, run the suite pinned to its serial:

```sh
adb devices                                   # the emulator's serial, and nothing you care about
adb -s emulator-5554 emu avd name             # must say ferrum_api36
adb -s emulator-5554 install -r -t app/build/outputs/apk/debug/app-debug.apk
adb -s emulator-5554 install -r -t app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk
adb -s emulator-5554 shell am instrument -w \
    com.ferrumsec.authenticator.test/androidx.test.runner.AndroidJUnitRunner
```

The emulator must have **no screen lock** when the suite starts (the Keystore tests set and
clear their own PIN, and `ScreenLockRemovalInstrumentedTest` removes and re-sets it on purpose)
and its keyguard must be dismissed. `ScreenLockRemovalInstrumentedTest` and the Keystore reading
have an Android 11 branch that no emulator here can exercise; when an API 30 image is available,
run that class and `DeviceVaultStateInstrumentedTest` on it.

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
