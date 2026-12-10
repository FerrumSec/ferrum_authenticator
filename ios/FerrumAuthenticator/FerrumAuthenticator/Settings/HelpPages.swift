//
//  HelpPages.swift
//  FerrumAuthenticator
//
//  Sprint S7: the three Settings sub-pages the live `s9` "Settings"
//  artboard's ABOUT section already draws rows for but no earlier sprint
//  built a destination for yet (`SettingsView`'s own "Sprint S4" header
//  note on `SettingsInertRow`) — "Why this app is offline" (FR-ST-3) and
//  "Open-source licences" (part of FR-ST-2) — plus one more row this
//  sprint adds that the artboard has no node for at all, `ClockDriftHelpView`
//  (FR-CD-5). All three are plain, static, no-core-call pages, pushed from
//  `SettingsView` as real `NavigationLink` destinations.
//

import SwiftUI

/// FR-ST-3: honest about what "offline" actually means on iOS, and how a
/// user can check it themselves — iOS has no `INTERNET`-permission
/// equivalent to point at (that's an Android concept; see this app's own
/// CLAUDE.md), so this describes the two things that *are* true and
/// *are* checkable on iOS: no networking API appears anywhere in this
/// shell's source, and the app works identically with the device in
/// Airplane Mode, because nothing it does ever reaches the network. It
/// does **not** claim iOS shows a permission toggle for this — that
/// mechanism doesn't exist here, and saying otherwise would be exactly the
/// kind of invented verification step I1 rules out.
struct OfflineExplanationView: View {
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                Text("Why this app is offline")
                    .font(.title2.weight(.bold))
                    .foregroundStyle(FerrumTheme.titleText)

                paragraph(
                    "Ferrum Authenticator has no account, no server, and no networking code at all. "
                        + "Every code it shows is generated entirely on this device from the secret keys stored "
                        + "in your vault — nothing is ever sent anywhere to produce one."
                )

                paragraph(
                    "Unlike Android, iOS has no single \u{201c}Internet permission\u{201d} toggle an app can be "
                        + "shown to be missing \u{2014} there's no system settings page that lists which apps can "
                        + "reach the network the way Android's app-permissions screen does. So this page describes "
                        + "what you actually *can* check on iOS, instead of pointing at a switch that doesn't exist here."
                )

                sectionHeading("How you can verify this yourself")

                bulletPoint(
                    "Turn on Airplane Mode and keep using Ferrum. Adding an account by setup key, viewing "
                        + "codes, exporting a backup, and everything else in this app work exactly the same with "
                        + "no connection at all \u{2014} because none of it ever needed one."
                )

                bulletPoint(
                    "Check Settings → Cellular (or Settings → [your name] → Subscriptions) and "
                        + "Settings → Wi-Fi → (i) next to a network for per-app or per-network data usage. "
                        + "Ferrum Authenticator reports no data usage there, because it makes none."
                )

                bulletPoint(
                    "The app's source code is public (see \u{201c}Source code\u{201d} on the previous screen) — "
                        + "searching it for networking APIs (`URLSession`, `Network.framework`, and similar) turns "
                        + "up none, because this app's shell is built not to use any."
                )
            }
            .padding(20)
        }
        .background(FerrumTheme.background.ignoresSafeArea())
        .navigationTitle("Offline by design")
        .navigationBarTitleDisplayMode(.inline)
    }

    private func sectionHeading(_ text: String) -> some View {
        Text(text)
            .font(.subheadline.weight(.bold))
            .foregroundStyle(FerrumTheme.labelText)
    }

    private func paragraph(_ text: String) -> some View {
        Text(text)
            .font(.body)
            .foregroundStyle(FerrumTheme.secondaryText)
            .fixedSize(horizontal: false, vertical: true)
    }

    private func bulletPoint(_ text: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Text("\u{2022}")
                .foregroundStyle(FerrumTheme.accent)
            Text(text)
                .font(.body)
                .foregroundStyle(FerrumTheme.secondaryText)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

/// FR-ST-2: every open-source dependency this app's *shared Rust core*
/// actually ships with, read live from each crate's own `Cargo.toml`
/// (`cargo metadata`) rather than guessed — see this sprint's hand-back
/// for the exact command. No Swift Package dependency exists in the iOS
/// shell itself (`FerrumAuthenticator.xcodeproj` has no
/// `XCRemoteSwiftPackageReference` at all — the Lottie runtime a few
/// screens' header comments mention is explicitly *not* wired up yet, for
/// the reason those comments give). Dev-only dependencies (`proptest`,
/// `hex`) never ship in a release binary, so they're intentionally left
/// off this list — this is the real, complete list, not a partial one
/// padded to look thorough.
struct LicensesView: View {
    private struct License: Identifiable {
        let id: String
        let license: String
        var name: String { id }
    }

    private let ferrumCore = License(id: "Ferrum Authenticator's own core (otp/uri/vault/crypto/import/ffi crates)", license: "MIT OR Apache-2.0")

    private let dependencies: [License] = [
        License(id: "argon2 0.6", license: "MIT OR Apache-2.0"),
        License(id: "base64 0.23", license: "MIT OR Apache-2.0"),
        License(id: "chacha20poly1305 0.11", license: "MIT OR Apache-2.0"),
        License(id: "data-encoding 2", license: "MIT"),
        License(id: "hmac 0.12", license: "MIT OR Apache-2.0"),
        License(id: "percent-encoding 2", license: "MIT OR Apache-2.0"),
        License(id: "rand_core 0.9", license: "MIT OR Apache-2.0"),
        License(id: "serde / serde_json 1", license: "MIT OR Apache-2.0"),
        License(id: "sha1 / sha2 0.10", license: "MIT OR Apache-2.0"),
        License(id: "thiserror 1", license: "MIT OR Apache-2.0"),
        License(id: "uniffi 0.33", license: "MPL-2.0"),
        License(id: "url 2", license: "MIT OR Apache-2.0"),
        License(id: "uuid 1", license: "MIT OR Apache-2.0"),
        License(id: "zeroize 1", license: "MIT OR Apache-2.0"),
    ]

    var body: some View {
        List {
            Section {
                row(for: ferrumCore)
            } header: {
                Text("This app")
            }
            Section {
                ForEach(dependencies) { dependency in
                    row(for: dependency)
                }
            } header: {
                Text("Rust dependencies (shared core)")
            } footer: {
                Text("The iOS shell itself has no Swift Package dependencies.")
            }
        }
        .navigationTitle("Open-source licences")
        .navigationBarTitleDisplayMode(.inline)
    }

    private func row(for license: License) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(license.name)
                .font(.body)
                .foregroundStyle(FerrumTheme.titleText)
            Text(license.license)
                .font(.footnote)
                .foregroundStyle(FerrumTheme.secondaryText)
        }
        .accessibilityElement(children: .combine)
    }
}

/// FR-CD-5: "explain rejected codes" by pointing at device clock drift —
/// pure copy, no network time check of any kind (I1). TOTP codes are only
/// valid because this device's clock and the service checking the code
/// agree on the time within a few seconds; the one thing actually worth
/// checking when a code is rejected is whether this device's clock itself
/// has drifted, which iOS's own Settings app (not this one) can fix.
struct ClockDriftHelpView: View {
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                Text("A code was rejected?")
                    .font(.title2.weight(.bold))
                    .foregroundStyle(FerrumTheme.titleText)

                Text(
                    "Time-based codes (TOTP) are only valid for a short window \u{2014} usually 30 seconds \u{2014} "
                        + "because they're generated from the current time, not sent anywhere to be checked. If "
                        + "this device's clock has drifted away from the real time, even by a little, the codes it "
                        + "generates can arrive outside that window and be rejected, even though the account's "
                        + "secret key is correct."
                )
                .font(.body)
                .foregroundStyle(FerrumTheme.secondaryText)
                .fixedSize(horizontal: false, vertical: true)

                Text("What to check")
                    .font(.subheadline.weight(.bold))
                    .foregroundStyle(FerrumTheme.labelText)

                Text(
                    "Open the Settings app → General → Date & Time, and make sure \u{201c}Set Automatically\u{201d} "
                        + "is turned on. That's the one setting that keeps this device's clock accurate — "
                        + "Ferrum Authenticator can't check or correct your device's clock itself (doing that would mean "
                        + "asking the network for the time, which this app never does — see \u{201c}Why this app is "
                        + "offline\u{201d})."
                )
                .font(.body)
                .foregroundStyle(FerrumTheme.secondaryText)
                .fixedSize(horizontal: false, vertical: true)

                Text(
                    "If codes keep failing after that, double-check the account was added with the right secret "
                        + "key (re-scanning the original QR code is the most reliable fix) and that it still matches "
                        + "the hash/digits/period the service expects, in Entry detail → Parameters."
                )
                .font(.footnote)
                .foregroundStyle(FerrumTheme.labelText)
                .fixedSize(horizontal: false, vertical: true)
            }
            .padding(20)
        }
        .background(FerrumTheme.background.ignoresSafeArea())
        .navigationTitle("Codes look wrong?")
        .navigationBarTitleDisplayMode(.inline)
    }
}

#Preview("Offline explanation") {
    NavigationStack { OfflineExplanationView() }
}

#Preview("Licences") {
    NavigationStack { LicensesView() }
}

#Preview("Clock drift") {
    NavigationStack { ClockDriftHelpView() }
}
