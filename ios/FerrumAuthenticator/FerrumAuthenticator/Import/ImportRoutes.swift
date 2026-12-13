//
//  ImportRoutes.swift
//  FerrumAuthenticator
//
//  What the Import screens push onto the navigation path to show one
//  another, and — from that — what each screen an import is started from
//  sits on (`ImportSourceScreen`).
//
//  These were private to the two screens that push them (`ImportView`,
//  `ThirdPartyImportView`) until 2026-12-13. They are here, apart from any
//  view, because a screen's "Done" now leaves by taking its *own* routes
//  off the path (`NavigationPath.leave(_:)`), not "the last element" —
//  and what a screen's own routes are has to be said in one place, where
//  it can be tested against what is actually pushed
//  (`ImportChoicesPathTests`).
//
//  Values only: no view, no core call.
//

import Foundation

/// The screens the Import list pushes (`ImportView`).
enum ImportRoute: Hashable {
    case ferrumVault
    case googleMigration
    case otherApps
    case cxf
    case plainList
}

/// The four sources behind "Other authenticator apps." `importEnte` is
/// handled by a dedicated small view (`EnteImportView`) since its result
/// type is `FfiPlainListImportResult`, not `FfiThirdPartyImportResult` — see
/// `ThirdPartyImportView.swift`'s header.
enum ThirdPartySource: String, Identifiable, CaseIterable {
    case aegis
    case twofas
    case proton

    var id: String { rawValue }

    var title: String {
        switch self {
        case .aegis: return "Aegis"
        case .twofas: return "2FAS"
        case .proton: return "Proton Authenticator"
        }
    }

    var subtitle: String {
        switch self {
        case .aegis: return "Plaintext export (.json)"
        case .twofas: return "Plaintext backup (.2fas)"
        case .proton: return "Export without a password"
        }
    }
}

/// The screens "Other authenticator apps" pushes (`ThirdPartyImportView`).
enum ThirdPartyRoute: Hashable {
    case source(ThirdPartySource)
    case ente
}

/// The screens an import is started from, each with the routes it sits on
/// when it is the last thing in the path — what `ImportView` and
/// `ThirdPartyImportView` push to show it.
enum ImportSourceScreen: Equatable {
    case ferrumVault
    case googleMigration
    case cxf
    case plainList
    /// Aegis, 2FAS or Proton: one level further down, under "Other
    /// authenticator apps".
    case otherApp(ThirdPartySource)
    case ente

    /// From the Import list down to the screen.
    var routes: [any Hashable] {
        switch self {
        case .ferrumVault:
            return [ImportRoute.ferrumVault]
        case .googleMigration:
            return [ImportRoute.googleMigration]
        case .cxf:
            return [ImportRoute.cxf]
        case .plainList:
            return [ImportRoute.plainList]
        case .otherApp(let source):
            return [ImportRoute.otherApps, ThirdPartyRoute.source(source)]
        case .ente:
            return [ImportRoute.otherApps, ThirdPartyRoute.ente]
        }
    }
}
