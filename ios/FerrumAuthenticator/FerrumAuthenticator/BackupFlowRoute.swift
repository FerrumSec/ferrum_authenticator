//
//  BackupFlowRoute.swift
//  FerrumAuthenticator
//
//  Sprint S5: the two destinations Export and Import can be reached from —
//  Settings' BACKUP section, the Code list's backup-reminder banner, and
//  (for Import only) Add account's "Import" row, per the PRD's "Export and
//  restore on a new phone" flow ("On the new phone: install, finish
//  onboarding, then Add, Import and choose the file"). One shared,
//  `Hashable` route type so every one of those `NavigationStack`s can
//  declare `.navigationDestination(for: BackupFlowRoute.self)` and push the
//  same two destinations, without tying either screen to one specific
//  host's `NavigationPath` the way `AddAccountRoute` deliberately is to the
//  add-account flow's own path.
//

import Foundation

enum BackupFlowRoute: Hashable {
    case export
    case importFlow
}
