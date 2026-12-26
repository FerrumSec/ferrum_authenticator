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

// --- Source check: who may name a seed-carrying record, and what app code must never call -----
// `FfiEntryDraft` and `FfiCodeParams` are generated data classes: their `toString()` prints the
// account's secret, and the generated file is not ours to change. So that one cannot be
// formatted by accident, the app carries a draft inside `PendingDraft` (whose text form says
// nothing) and only the few files that must hand the record to the core, or show its fields,
// name it at all. This task keeps that true: a new file that names one of these types, or
// touches `secretBase32`, fails the build until it is added to the list below — on purpose,
// by someone who has looked at what that file does with it.
//
// The second rule is I2's "no logging", and "nothing in saved instance state", as a check rather
// than a habit: these calls have no business anywhere in the app's own code.
//
// The third rule is the core's boundary. A Kotlin string can hold half of a surrogate pair, and
// the generated binding throws its own `CharacterCodingException` on one — not an error any
// screen catches — so every call into the core goes through `CoreBoundary.kt`, which answers it:
// the core's free functions through `Core`, the vault through `GuardedVault` (which is all
// `VaultRepository` hands out). A file that reaches one of those functions for itself, or opens
// a `VaultHandle` of its own, has a call that an `otpauth://` link from any other app, a scanned
// code or a pasted text can crash the app through; this fails the build instead. The rule is an
// allow-list, not a list of the functions there happen to be: see it below.
//
// It reads source text — every source set, except the one generated bindings file and the tests —
// so it is exact about names and blind to types. Comments are taken out first, by something that
// knows a comment from a string (a `/*` inside a string is not one; a comment in the middle of a
// name is); everything else is scanned, strings included. Files are told apart by their path,
// not their name. A Java source file is refused outright: Java reads `\u…` escapes before
// anything else, so what a scan of its text sees is not what the compiler sees — and the app has
// none. What a text scan cannot see stays open: a name put together at run time ("Vault" +
// "Handle") for reflection.
val checkSeedHandling = tasks.register("checkSeedHandling") {
    description = "Fails the build if a seed-carrying FFI record is named outside the files " +
        "allowed to touch one, if app code logs or saves instance state, if the core is " +
        "reached anywhere but through CoreBoundary.kt and VaultRepository.kt, or if anything " +
        "could read the text of a panic in the core."
    // Everything that is compiled into the app, in any source set and either language — not
    // only `src/main/kotlin/com` — except the one generated bindings file and the tests (which
    // open scratch vaults of their own on purpose). The trees are rooted at each source set's
    // `kotlin` and `java` directories, never at `src` itself: `src/main/jniLibs` is another
    // task's output, and a tree that merely contains it makes Gradle refuse the build.
    val generatedBindings = "generated/uniffi/ferrum_ffi/ferrum_ffi.kt"
    val sourceSets = file("src").listFiles { dir -> dir.isDirectory && dir.name !in setOf("androidTest", "test") }
        .orEmpty().sortedBy { it.name }
    val sources = files(
        sourceSets.flatMap { sourceSet ->
            listOf("kotlin", "java").map { language ->
                fileTree(sourceSet.resolve(language)) {
                    include("**/*.kt", "**/*.java")
                    if (sourceSet.name == "main" && language == "kotlin") exclude(generatedBindings)
                }
            }
        },
    )
    val marker = layout.buildDirectory.file("checks/seed-handling.ok")
    val root = projectDir
    inputs.files(sources)
    outputs.file(marker)
    doLast {
        // The files the rules make an exception for — each by its one path, so that a second
        // file of the same name somewhere else is held to the rules like any other.
        val app = "src/main/kotlin/com/ferrumsec/authenticator"
        val coreBoundary = "$app/CoreBoundary.kt"
        val vaultRepository = "$app/VaultRepository.kt"
        fun pathOf(file: File) = file.relativeTo(root).invariantSeparatorsPath

        val seedRecordNames = listOf("FfiEntryDraft", "FfiCodeParams", "FfiCxfExportResult", "secretBase32")
        val mayNameThem = setOf(
            "$app/PendingDraft.kt", // holds the draft; the one place its type is wrapped
            "$app/ui/ConfirmEntryScreen.kt", // shows a draft's fields
            coreBoundary, // the one place the core is called: passes these records through, never formats one
        )
        val neverInAppCode = listOf(
            "android.util.Log", "Log.d(", "Log.e(", "Log.i(", "Log.v(", "Log.w(", "Log.wtf(",
            "println(", "printStackTrace(", "Timber.",
            "rememberSaveable", "SavedStateHandle",
        )

        // The core is reached through two files. This rule does not list what is forbidden —
        // a function added to the core later would not be on such a list — it lists the little
        // that is allowed, and refuses every other mention of the generated package:
        //  - outside CoreBoundary.kt, a reference to `uniffi.ferrum_ffi.<name>` (an import, or
        //    written out in place, in any spacing, across lines, in backticks, with a comment
        //    in the middle, or inside a string) may only name a record, enum or error of the
        //    interface (`Ffi…`, but none of the binding's `FfiConverter…` objects, which are
        //    what encodes and decodes for it) or the handle's interface. So no free function —
        //    every one of them starts with a lower-case letter — no wildcard import, and none
        //    of the binding's internals;
        //  - no file may declare itself part of the generated package, where everything in it
        //    is in reach without an import;
        //  - outside VaultRepository.kt, the name `VaultHandle` does not appear in code at
        //    all: not its constructor, not a reference to it, not a subclass, an alias or a
        //    named constructor. Everything else works with `VaultHandleInterface`.
        val generatedName = Regex("uniffi\\s*\\.\\s*ferrum_ffi\\s*\\.\\s*(\\*|[A-Za-z_][A-Za-z0-9_]*)")
        val allowedOutsideTheBoundary = Regex("Ffi(?!Converter)[A-Z][A-Za-z0-9]*|VaultHandleInterface")
        val declaresTheGeneratedPackage = Regex("(?<![A-Za-z0-9_.])package\\s+uniffi(?![A-Za-z0-9_])")
        val theHandleItself = Regex("(?<![A-Za-z0-9_])VaultHandle(?![A-Za-z0-9_])")

        // A panic in the core arrives as the binding's `InternalException`, and its message is
        // the panic's text: whatever the core had in hand when it gave up. Nothing may read,
        // show, log or rethrow it (owner's decision of 2026-12-13; I2). What a scan of source
        // text can hold to, it holds to:
        //  - no file but CoreBoundary.kt names `InternalException` at all — so nothing else
        //    can catch one as such, construct one or pass one on by type;
        //  - in CoreBoundary.kt the name appears only in its import and in
        //    `catch (unread: InternalException)`, and the word `unread` appears nowhere else:
        //    the exception is caught and nothing whatever is done with it;
        //  - CoreBoundary.kt catches nothing wider, so one cannot be caught there under
        //    another name. This is held from the other end: not "no catch of a type on a list
        //    of wide ones" but "every `catch` in the file is one of four, written exactly so"
        //    — the panic, and the three things a call there can raise that are neither a panic
        //    nor the core's own error. Anything else after the word `catch` is refused, a
        //    trailing comma and an annotated parameter included. And the four names are held
        //    to the classes they mean: each must be imported by its own full name (an explicit
        //    import outranks anything declared in the package), the file may not import
        //    anything under another name (`import … as …`), declare a type alias, or declare a
        //    type with one of those names. No `runCatching` either.
        // What it cannot see: a `catch (e: Exception)` elsewhere that reads what it caught.
        // None is handed one by a call the app makes — every such call is made in
        // CoreBoundary.kt, or under `Core.opening`, or is the wipe in VaultRepository.kt, which
        // reads nothing — and `CoreBrokenOffInstrumentedTest` holds that to be so for every
        // method of the handle and every free function. One path is not a call the app makes:
        // the native handle is freed by the garbage collector's cleaner, on a thread of the
        // runtime's, and a panic in the core's destructor would be raised there (on API 30–32
        // JNA's cleaner logs it). Nothing here can reach that; it is said where the claim is
        // made (CoreBoundary.kt, android/README.md).
        val theBindingsOwnError = Regex("(?<![A-Za-z0-9_])InternalException(?![A-Za-z0-9_])")
        val unreadName = Regex("(?<![A-Za-z0-9_])unread(?![A-Za-z0-9_])")
        val caughtAndDropped = Regex("catch\\s*\\(\\s*unread\\s*:\\s*InternalException\\s*\\)")
        val importOfIt = Regex("import\\s+uniffi\\s*\\.\\s*ferrum_ffi\\s*\\.\\s*InternalException(?![A-Za-z0-9_])")
        val anyCatchWord = Regex("(?<![A-Za-z0-9_])catch(?![A-Za-z0-9_])")
        val theOnlyCatches = Regex(
            "catch\\s*\\(\\s*(unread\\s*:\\s*InternalException|e\\s*:\\s*CharacterCodingException|" +
                "e\\s*:\\s*FfiOtpException|e\\s*:\\s*IllegalStateException)\\s*\\)",
        )
        val whatTheCaughtNamesMustMean = listOf(
            "uniffi.ferrum_ffi.InternalException",
            "java.nio.charset.CharacterCodingException",
            "uniffi.ferrum_ffi.FfiOtpException",
            "java.lang.IllegalStateException",
        )
        val importUnderAnotherName = Regex("(?m)^[ \\t]*import[ \\t][^\\n]*[ \\t]as[ \\t]")
        val typeAlias = Regex("(?<![A-Za-z0-9_])typealias(?![A-Za-z0-9_])")
        val declaresACaughtName = Regex(
            "(?<![A-Za-z0-9_])(class|object|interface)\\s+(InternalException|CharacterCodingException|FfiOtpException|IllegalStateException)(?![A-Za-z0-9_])",
        )

        // Reflection is how a name is put together at run time, which no scan of source text
        // can follow — to a private member of `Core`, say, such as the place its tests put
        // functions that break off. The app's own code has no use for it, so it has none.
        //
        // Looked for in the code of each file as one text — comments and the insides of
        // strings taken out, so that a word of the user's language is not mistaken for a call
        // — and as words in their own right: not `.getField` on one line, which
        // `with(x) { getField("…") }` and a line break after `Class` both get past, but
        // `getField` wherever it stands.
        //
        // **What this rule is:** a guard against a mistake — against reaching, without
        // meaning to, past the one place the core is called from. It is not a defence against
        // someone determined; whoever can edit the app's sources can edit this file. The
        // things it protects are held by the compiler (`private`) first and by tests second;
        // this catches the ways around the compiler that still compile.
        fun word(name: String) = "(?<![A-Za-z0-9_])$name(?![A-Za-z0-9_])"
        fun dotted(vararg parts: String) = parts.joinToString("\\s*\\.\\s*")
        val reflection = listOf(
            dotted("java", "lang", "reflect"), dotted("java", "lang", "invoke"), dotted("kotlin", "reflect"), dotted("sun", "misc"),
            word("MethodHandles"), word("VarHandle"), word("Unsafe"), word("forName"), word("loadClass"),
            "[A-Za-z]*Accessible", word("canAccess"),
            // A `Class`'s own ways to its members, as Java methods and as Kotlin properties.
            "getDeclared[A-Za-z]*", "declaredMember[A-Za-z]*", word("declaredFields"), word("declaredMethods"), word("declaredConstructors"),
            word("getFields?"), word("getMethods?"), word("getConstructors?"), word("fields"), word("methods"), word("constructors"),
            word("newInstance"),
            // Kotlin's.
            word("KClass"), word("KProperty\\d*"), word("KMutableProperty\\d*"), word("KFunction\\d*"), word("KCallable"),
            word("members"), word("memberProperties"), word("memberFunctions"),
            word("javaField"), word("javaMethod"), word("javaGetter"), word("javaSetter"),
        ).map { Regex(it) }

        // Two more ways past what the compiler holds, each by a name that has no other use:
        //  - `@Suppress("INVISIBLE_MEMBER", "INVISIBLE_REFERENCE")` makes Kotlin 1.9 let a file
        //    use what is private to another. Refused anywhere in the app's code, strings
        //    included (that is where the names stand);
        //  - the binding's free functions live in `BindingFunctions`, private to
        //    CoreBoundary.kt. No other file has a reason to say the word.
        val visibilitySuppression = Regex("INVISIBLE_[A-Z_]+")
        val theBindingsFunctions = Regex(word("BindingFunctions"))
        // And one name that is two files' business: the guard every screen holds, and the
        // session's word that its handle was closed in place of a lock. Nothing else constructs
        // a guard, casts to one, or has anything to say about that.
        val theGuardAndItsSession = Regex(word("(GuardedVault|closedInPlaceOfALock)"))

        // A Kotlin file's text with its comments blanked out — and nothing else: strings stay,
        // and so does any code inside a string's `${…}`. It has to know a string from code to
        // know a comment: `"otpauth://…"` holds no comment, a raw string may hold a line that
        // begins `/*`, and Kotlin's block comments nest. Line breaks are kept, so a line of the
        // result is the same line of the file.
        fun withoutComments(source: String, withoutStrings: Boolean = false): String {
            val out = StringBuilder(source.length)
            // What the scan is inside of, innermost last: 'c' code, 's' a string, 'r' a raw
            // string. Beside each, for code inside a `${…}`, how many `{` are open in it.
            val inside = ArrayDeque(listOf('c'))
            val braces = ArrayDeque(listOf(0))
            fun enter(mode: Char) {
                inside.addLast(mode)
                braces.addLast(0)
            }
            fun leave() {
                inside.removeLast()
                braces.removeLast()
            }
            var i = 0
            fun at(token: String) = source.startsWith(token, i)
            fun keep(count: Int) {
                out.append(source, i, i + count)
                i += count
            }
            fun blank(count: Int) {
                repeat(count) { out.append(if (source[i + it] == '\n') '\n' else ' ') }
                i += count
            }
            // What a string says — not its quotes, and not the code inside a `${…}`.
            fun said(count: Int) = if (withoutStrings) blank(count) else keep(count)
            while (i < source.length) {
                val c = source[i]
                when (inside.last()) {
                    'c' -> when {
                        at("//") -> {
                            var end = source.indexOf('\n', i)
                            if (end < 0) end = source.length
                            blank(end - i)
                        }
                        at("/*") -> {
                            var depth = 1
                            blank(2)
                            while (i < source.length && depth > 0) {
                                when {
                                    at("/*") -> { depth += 1; blank(2) }
                                    at("*/") -> { depth -= 1; blank(2) }
                                    else -> blank(1)
                                }
                            }
                        }
                        at("\"\"\"") -> { keep(3); enter('r') }
                        c == '"' -> { keep(1); enter('s') }
                        c == '\'' -> {
                            // A character literal — 'x', '\n', 'A', '"' — is kept whole,
                            // so that a quote inside one does not open a string.
                            val close = if (i + 1 < source.length && source[i + 1] == '\\') {
                                source.indexOf('\'', i + 3)
                            } else {
                                i + 2
                            }
                            val literal = close in (i + 2)..(i + 8) && close < source.length && source[close] == '\'' &&
                                '\n' !in source.substring(i, close)
                            keep(if (literal) close - i + 1 else 1)
                        }
                        c == '{' -> { braces[braces.lastIndex] += 1; keep(1) }
                        c == '}' -> {
                            if (inside.size > 1 && braces.last() == 0) {
                                keep(1)
                                leave() // the end of a `${…}`: back in its string
                            } else {
                                if (braces.last() > 0) braces[braces.lastIndex] -= 1
                                keep(1)
                            }
                        }
                        else -> keep(1)
                    }
                    's' -> when {
                        c == '\\' && i + 1 < source.length -> said(2)
                        at("\${") -> { keep(2); enter('c') }
                        c == '"' || c == '\n' -> { keep(1); leave() }
                        else -> said(1)
                    }
                    else -> when {
                        at("\${") -> { keep(2); enter('c') }
                        at("\"\"\"") -> {
                            var quotes = 3
                            while (i + quotes < source.length && source[i + quotes] == '"') quotes += 1
                            keep(quotes)
                            leave()
                        }
                        else -> said(1)
                    }
                }
            }
            return out.toString()
        }

        val problems = mutableListOf<String>()
        sources.files.sortedBy { it.path }.forEach { file ->
            val path = pathOf(file)
            if (file.extension != "kt") {
                problems += "$path is not Kotlin; this check cannot read it as its compiler does, and the app's own code has no need of it"
                return@forEach
            }
            // Backticks dropped, so that a quoted name is still that name.
            val text = withoutComments(file.readText()).replace("`", "")
            // The same without what its strings say: same length, same lines.
            val code = withoutComments(file.readText(), withoutStrings = true).replace("`", "")
            fun lineOf(index: Int) = text.substring(0, index).count { it == '\n' } + 1
            text.split('\n').forEachIndexed { index, line ->
                if (line.isBlank()) return@forEachIndexed
                val where = "$path:${index + 1}"
                if (path !in mayNameThem) {
                    seedRecordNames.filter { it in line }.forEach {
                        problems += "$where names `$it`, a record that carries a seed, outside the files allowed to"
                    }
                }
                neverInAppCode.filter { it in line }.forEach {
                    problems += "$where uses `$it`"
                }
                if (path != vaultRepository && theHandleItself.containsMatchIn(line)) {
                    problems += "$where names `VaultHandle`; the vault is opened in VaultRepository.kt and used through `VaultHandleInterface`"
                }
            }
            // On the whole text, so that something broken over lines is still one thing.
            reflection.forEach { pattern ->
                pattern.findAll(code).forEach { match ->
                    problems += "$path:${lineOf(match.range.first)} uses reflection (`${match.value.replace(Regex("\\s+"), "")}`); " +
                        "the app's own code reaches nothing by a name made at run time"
                }
            }
            visibilitySuppression.findAll(text).forEach { match ->
                problems += "$path:${lineOf(match.range.first)} names `${match.value}`, which is how a file is let at what is private to another"
            }
            if (path != coreBoundary) {
                theBindingsFunctions.findAll(text).forEach { match ->
                    problems += "$path:${lineOf(match.range.first)} names `BindingFunctions`; the core's free functions are called through `Core` and nothing else"
                }
            }
            if (path != coreBoundary && path != vaultRepository) {
                theGuardAndItsSession.findAll(text).forEach { match ->
                    problems += "$path:${lineOf(match.range.first)} names `${match.value}`; the guard is made, and told its handle was closed, " +
                        "in VaultRepository.kt and nowhere else"
                }
            }
            declaresTheGeneratedPackage.findAll(text).forEach { match ->
                problems += "$path:${lineOf(match.range.first)} declares itself part of the generated package"
            }
            if (path != coreBoundary) {
                theBindingsOwnError.findAll(text).forEach { match ->
                    problems += "$path:${lineOf(match.range.first)} names `InternalException`; a call the core broke off " +
                        "is dealt with in CoreBoundary.kt and nowhere else (it arrives everywhere else as `Core.brokeOff`)"
                }
            } else {
                val dropped = caughtAndDropped.findAll(text).map { it.range }.toList()
                val imported = importOfIt.findAll(text).map { it.range }.toList()
                fun within(index: Int, ranges: List<IntRange>) = ranges.any { index in it }
                theBindingsOwnError.findAll(text).forEach { match ->
                    if (!within(match.range.first, dropped) && !within(match.range.first, imported)) {
                        problems += "$path:${lineOf(match.range.first)} uses `InternalException` other than to import it or in " +
                            "`catch (unread: InternalException)`"
                    }
                }
                unreadName.findAll(text).forEach { match ->
                    if (!within(match.range.first, dropped)) {
                        problems += "$path:${lineOf(match.range.first)} does something with `unread`, the caught panic; " +
                            "its text is never read, passed on, logged or rethrown"
                    }
                }
                if (dropped.isEmpty()) {
                    problems += "$path no longer catches the binding's `InternalException`: a panic in the core would close the app"
                }
                Regex("(?<![A-Za-z0-9_])runCatching(?![A-Za-z0-9_])").findAll(text).forEach { match ->
                    problems += "$path:${lineOf(match.range.first)} uses `runCatching`, which catches everything — a panic " +
                        "included — without a `catch` this check can read"
                }
                anyCatchWord.findAll(text).forEach { match ->
                    val asAllowed = theOnlyCatches.find(text, match.range.first)
                    if (asAllowed == null || asAllowed.range.first != match.range.first) {
                        val seen = text.substring(match.range.first, minOf(text.length, match.range.first + 60)).substringBefore('\n')
                        problems += "$path:${lineOf(match.range.first)} has `${seen.trim()}`; every catch in CoreBoundary.kt is one of " +
                            "`catch (unread: InternalException)`, `catch (e: CharacterCodingException)`, `catch (e: FfiOtpException)`, " +
                            "`catch (e: IllegalStateException)`, written exactly so, so that a panic cannot be caught under another name"
                    }
                }
                whatTheCaughtNamesMustMean.forEach { fullName ->
                    val itsImport = Regex("(?m)^[ \\t]*import[ \\t]+" + Regex.escape(fullName) + "[ \\t]*$")
                    if (!itsImport.containsMatchIn(text)) {
                        problems += "$path does not import `$fullName` by that name; without it `${fullName.substringAfterLast('.')}` " +
                            "in a catch could mean something else"
                    }
                }
                importUnderAnotherName.findAll(text).forEach { match ->
                    problems += "$path:${lineOf(match.range.first)} imports something under another name; in CoreBoundary.kt a name means what it says"
                }
                typeAlias.findAll(text).forEach { match ->
                    problems += "$path:${lineOf(match.range.first)} declares a type alias; in CoreBoundary.kt a name means what it says"
                }
                declaresACaughtName.findAll(text).forEach { match ->
                    problems += "$path:${lineOf(match.range.first)} declares its own `${match.groupValues[2]}`"
                }
            }
            if (path != coreBoundary) {
                generatedName.findAll(text).forEach { match ->
                    val name = match.groupValues[1]
                    val allowed = allowedOutsideTheBoundary.matches(name) ||
                        (name == "VaultHandle" && path == vaultRepository)
                    if (!allowed) {
                        problems += "$path:${lineOf(match.range.first)} reaches `uniffi.ferrum_ffi.$name`; " +
                            "outside CoreBoundary.kt only the interface's records, enums and errors may be named"
                    }
                }
            }
        }
        if (problems.isNotEmpty()) {
            throw GradleException(
                "checkSeedHandling (see app/build.gradle.kts):\n  " + problems.distinct().joinToString("\n  "),
            )
        }
        marker.get().asFile.apply {
            parentFile.mkdirs()
            writeText("ok\n")
        }
    }
}

tasks.named("preBuild") {
    dependsOn(checkSeedHandling)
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

// The Play upload key. It lives outside this (public) repository, and its password in the macOS
// Keychain; android/release-bundle.sh passes both in through the environment. Without them a
// release build is simply unsigned, so building from source needs no key. One without the other is
// an error rather than a quietly unsigned bundle.
val uploadKeystore: String? = System.getenv("FERRUM_UPLOAD_KEYSTORE")?.takeIf { it.isNotBlank() }
val uploadPassword: String? = System.getenv("FERRUM_UPLOAD_PASSWORD")?.takeIf { it.isNotBlank() }
require((uploadKeystore == null) == (uploadPassword == null)) {
    "Set both FERRUM_UPLOAD_KEYSTORE and FERRUM_UPLOAD_PASSWORD, or neither."
}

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
        versionName = "1.0.0"

        // About screen (FR-ST-2): BuildConfig.VERSION_NAME/VERSION_CODE already exist for free
        // from the fields above; GIT_COMMIT_HASH is the one addition, so the screen never
        // hardcodes or fakes either value.
        buildConfigField("String", "GIT_COMMIT_HASH", "\"$gitShortHash\"")

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"

    }

    signingConfigs {
        if (uploadKeystore != null) {
            create("upload") {
                storeFile = file(uploadKeystore)
                storePassword = uploadPassword
                keyAlias = "upload"
                keyPassword = uploadPassword
            }
        }
    }

    buildTypes {
        // Which ABIs are packaged is decided per build type, not in defaultConfig: the two
        // lists are added together, so anything named there would ship in release as well.
        release {
            isMinifyEnabled = false
            signingConfig = signingConfigs.findByName("upload")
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
