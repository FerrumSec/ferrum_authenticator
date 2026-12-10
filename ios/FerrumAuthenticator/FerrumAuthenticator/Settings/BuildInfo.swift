//
//  BuildInfo.swift
//  FerrumAuthenticator
//
//  Sprint S7, FR-ST-2: assembles the About section's "Version" row —
//  marketing version + build number from the bundle (never hardcoded,
//  per the task's own instruction) plus a short git commit hash that
//  matches the tagged commit this build was made from.
//
//  The hash itself is *not* computed here or anywhere in Swift — Swift
//  code has no access to the repository `.git` directory at build time in
//  a way that would be meaningful inside a signed app bundle, and baking
//  one in by hand would drift from reality the moment a new commit lands.
//  Instead, a new Xcode Run Script build phase ("Embed Git Commit Hash",
//  see the project's own `.pbxproj` entry) runs `git rev-parse --short
//  HEAD` against the repo root at build time and writes the result into
//  the *built* Info.plist (`BUILT_PRODUCTS_DIR`, after the source
//  `Info.plist` has already been copied into the app bundle) under the
//  key `FerrumBuildGitHash` — never editing the checked-in source
//  `Info.plist`. `versionString(bundle:)` below just reads that key back
//  out, same as the two standard `CFBundle*` keys.
//
//  Falls back to "unknown" (not a fake hash) if the key is missing — e.g.
//  a build run outside a git checkout, or before the script phase has run
//  once — rather than ever fabricating one.
//

import Foundation

enum BuildInfo {
    /// "1.0 (3) · a1b2c3d" — marketing version, build number, and short
    /// git hash, in the same order the `s9` artboard's own "Version" row
    /// shows them ("1.0.0 (a1b2c3d)"). Kept as three separately-testable
    /// inputs (`shortVersion`/`build`/`gitHash`) rather than reading
    /// `Bundle.main` directly, so this is unit-testable without a real
    /// app bundle.
    static func versionString(shortVersion: String?, build: String?, gitHash: String?) -> String {
        let version = (shortVersion?.isEmpty == false) ? shortVersion! : "1.0"
        let hash = (gitHash?.isEmpty == false) ? gitHash! : "unknown"
        if let build, !build.isEmpty {
            return "\(version) (\(build)) \u{00b7} \(hash)"
        }
        return "\(version) \u{00b7} \(hash)"
    }

    /// The production call site: reads the three inputs above from the
    /// running app's own bundle.
    static func versionString(bundle: Bundle = .main) -> String {
        versionString(
            shortVersion: bundle.infoDictionary?["CFBundleShortVersionString"] as? String,
            build: bundle.infoDictionary?["CFBundleVersion"] as? String,
            gitHash: bundle.infoDictionary?["FerrumBuildGitHash"] as? String
        )
    }
}
