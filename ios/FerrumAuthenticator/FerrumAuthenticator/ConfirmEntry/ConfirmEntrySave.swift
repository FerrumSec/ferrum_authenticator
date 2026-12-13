//
//  ConfirmEntrySave.swift
//  FerrumAuthenticator
//
//  What "Save" on Confirm entry comes to — decided here, apart from the
//  view, so that it can be held to by a test.
//
//  FR-AC-6: an account that is already in the vault is neither added
//  silently nor refused silently; the user is asked. That question is the
//  core's to raise (`findDuplicate`: secret + issuer + account, compared
//  in Rust), and so **nothing is added unless the core has answered it**.
//  Until 2026-12-13 a check that did not answer — the core broke the call
//  off — read as "no duplicate", and the account went in unasked. Now it
//  stops there, with the one sentence for a call the core broke off
//  ("Something went wrong. Try again."), and nothing is added. The same
//  as Android.
//
//  The same holds for a check that could not be made because the vault
//  has locked: nothing is added, and nothing is said — the Lock screen is
//  already in front (`VaultFailureMessage`'s first rule).
//

import Foundation

@MainActor
enum ConfirmEntrySave {
    /// What became of a tap.
    enum Step: Equatable {
        /// The account is already in the vault. Nothing has been added:
        /// the user is asked first, and "Keep both" is `addAnyway`.
        case askAboutDuplicate(FfiEntry)
        /// The account is in the vault.
        case added
        /// The tap did not end in an account added. What the screen says,
        /// or `nil` to say nothing (the vault locked).
        ///
        /// Nothing was added — with one exception: an add the core broke
        /// off (`CoreBrokeOff`, said as "Something went wrong. Try
        /// again.") may have gone through, with only its answer lost. The
        /// list is read again at once (`VaultSession.changing`) and shows
        /// it; and a second Save of the same account then finds it, and
        /// asks about it as a duplicate. (A duplicate check the core broke off
        /// ends here too, and has added nothing: no add was made.)
        case notAdded(String?)
    }

    /// "Save": the duplicate check first, and the account only if the
    /// core answered that nothing in the vault matches it.
    static func save(_ draft: FfiEntryDraft, in session: VaultSession) -> Step {
        do {
            if let duplicate = try session.findDuplicate(draft: draft) {
                return .askAboutDuplicate(duplicate)
            }
        } catch {
            // The check did not answer. Not "no duplicate": nothing is
            // added on the strength of it.
            return .notAdded(message(for: error))
        }
        return addAnyway(draft, in: session)
    }

    /// The account is added without the check: "Keep both", after the
    /// question — and what `save` comes to once the check has answered.
    static func addAnyway(_ draft: FfiEntryDraft, in session: VaultSession) -> Step {
        do {
            try session.addEntry(draft: draft)
            return .added
        } catch {
            return .notAdded(message(for: error))
        }
    }

    /// One fixed sentence per kind of failure, and none at all if the
    /// vault locked under the call (`VaultFailureMessage`).
    private static func message(for error: Error) -> String? {
        VaultFailureMessage.message(forChange: error, otherwise: VaultFailureMessage.couldNotSaveAccount)
    }
}
