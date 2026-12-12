//
//  OnboardingCopy.swift
//  FerrumAuthenticator
//
//  The one sentence onboarding owes a restored iPhone (owner's decision,
//  2026-12-11). A phone restored from a backup, or set up from another
//  phone, arrives with the app and its preferences but without the vault
//  file (excluded from backup) and without the vault key (Keychain,
//  `ThisDeviceOnly`); the app recognises that there is nothing on the
//  device and onboards it (`DeviceVaultFacts`, `LaunchRoute`). This is
//  where it says why the codes are not there, and how to get them back.
//
//  Shown on the backup step (`OnboardingView`), to everyone: once a
//  restored phone's stale preferences are cleared it cannot be told from a
//  new one, and the sentence is true either way. Kept apart from the view
//  so the wording is pinned by a test.
//

import Foundation

enum OnboardingCopy {
    static let restoreNote =
        "Codes are not part of an iCloud or computer backup of this iPhone, so they don't come back "
        + "with a restore or move to a new phone. To bring them back, import a backup file you exported."

    /// What the app-lock step says about the passcode it is about to rely
    /// on (owner's wording, approved 2026-12-12). The key this step
    /// creates is kept by the iPhone's secure hardware for as long as the
    /// iPhone has a passcode; removing the passcode destroys the key, and
    /// no vault opens without it. Said here, before anything is stored,
    /// and again on the Export screen (`ExportCopy.backupNote`).
    static let passcodeNote =
        "If you remove this iPhone's passcode, Ferrum can no longer open your vault. Keep a backup."
}
