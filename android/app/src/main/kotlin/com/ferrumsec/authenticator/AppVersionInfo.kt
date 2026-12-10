package com.ferrumsec.authenticator

/**
 * FR-ST-2's "version... and a build hash that matches the tagged commit" — the pure string
 * assembly behind both the Settings "Version" row and [ui.AboutScreen], kept out of either
 * composable so the exact format (and its edge case: no git checkout, e.g. a source tarball
 * build, where [com.ferrumsec.authenticator.BuildConfig.GIT_COMMIT_HASH] falls back to `"unknown"`
 * rather than a fabricated hash — see `app/build.gradle.kts`) has a direct unit test.
 */
object AppVersionInfo {

    /** `"0.1.0 (a1b2c3d)"`, or `"0.1.0 (unknown build)"` if [commitHash] is the unresolved fallback. */
    fun versionLabel(versionName: String, commitHash: String): String {
        return if (commitHash.isBlank() || commitHash == "unknown") {
            "$versionName (unknown build)"
        } else {
            "$versionName ($commitHash)"
        }
    }
}
