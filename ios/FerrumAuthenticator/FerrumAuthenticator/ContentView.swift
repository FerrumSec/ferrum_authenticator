//
//  ContentView.swift
//  FerrumAuthenticator
//
//  Trivial proof-of-plumbing screen for sprint S0: calls the UniFFI-generated
//  `ferrumVersion()` binding (from ios/Generated/ferrum_ffi.swift, backed by
//  the `ferrum_ffi` Rust crate) and renders the result. No crypto or parsing
//  happens here (invariant I3) — the string comes back fully formed from the
//  core.
//

import SwiftUI

struct ContentView: View {
    private var coreVersion: String {
        ferrumVersion()
    }

    var body: some View {
        VStack(spacing: 12) {
            Text("Ferrum core v\(coreVersion)")
                .font(.title2)
                .accessibilityIdentifier("ferrumVersionLabel")
        }
        .padding()
    }
}

#Preview {
    ContentView()
}
