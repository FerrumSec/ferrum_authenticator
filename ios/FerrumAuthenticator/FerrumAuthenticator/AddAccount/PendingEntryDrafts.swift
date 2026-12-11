//
//  PendingEntryDrafts.swift
//  FerrumAuthenticator
//
//  The accounts waiting on Confirm entry — scanned, typed by hand, or
//  opened from an `otpauth://` link. A draft carries the account's secret,
//  so it is not passed along inside the navigation path (SwiftUI's own
//  storage, which a lock cannot reach and which SwiftUI keeps for as long
//  as it likes): `AddAccountRoute.confirm` carries a `SecretToken`, and
//  the draft it names waits here.
//
//  Owned by `CodeListView`, which owns the add-account flow. A draft is
//  released when its Confirm entry screen goes away — saved, cancelled or
//  backed out of — and all of them are dropped the moment the vault locks
//  (`SecretSlots` is a `SecretHolder`; see `VaultSession.lock()`). The
//  secret inside a draft is a `String`: dropped, not overwritten.
//

import Foundation

typealias PendingEntryDrafts = SecretSlots<FfiEntryDraft>
