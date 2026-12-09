//
//  FerrumAuthenticatorApp.swift
//  FerrumAuthenticator
//
//  Sprint S3 ("Shell MVP"): wires up the real nine-screen app's first four
//  screens — Onboarding, Add account, Confirm entry, Code list — replacing
//  the S0 scaffold (`ContentView`, now removed) that only proved the UniFFI
//  binding was callable.
//
//  Lottie decision for this sprint: `assets/lottie/hero-mark.json` (the
//  animated mark `quar-design-source` calls for on Onboarding and Lock) is
//  *not* wired up with `lottie-ios` this sprint. Reasoning, stated
//  explicitly per the task's own instruction not to silently skip it:
//  adding a remote Swift Package dependency means hand-editing
//  `project.pbxproj` to add `XCRemoteSwiftPackageReference`/
//  `XCSwiftPackageProductDependency` entries (there is no interactive
//  Xcode UI available in this environment to add it the normal way) and
//  then resolving that package graph over the network during the build —
//  real integration work, and risk, that this sprint's actual job (wiring
//  four screens to the `ffi` crate) doesn't need. The static PNG mark
//  (`assets/app-icon/ferrum-authenticator-icon-1024.png`, exported from the
//  same Quar project, not hand-drawn) stands in on Onboarding instead — see
//  `OnboardingView`'s `heroMark` for where. Wiring the real Lottie
//  animation is a clean follow-up, ideally done with Xcode's own package
//  UI by someone with interactive access, or picked up alongside S4's real
//  Lock screen, which needs the identical asset.
//

import SwiftUI

@main
struct FerrumAuthenticatorApp: App {
    @StateObject private var session = VaultSession()

    var body: some Scene {
        WindowGroup {
            RootView()
                .environmentObject(session)
        }
    }
}
