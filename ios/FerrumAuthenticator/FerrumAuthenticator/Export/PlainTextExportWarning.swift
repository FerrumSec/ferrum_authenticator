//
//  PlainTextExportWarning.swift
//  FerrumAuthenticator
//
//  Sprint S6, FR-EX-3: "an explicit warning that the resulting file is not
//  encrypted and anyone who gets it can see every account" — pure string
//  content so it's unit-testable and so it can be asserted, in a test, to
//  be worded distinctly from `ExportView`'s encrypted-export warning
//  ("Ferrum cannot recover this passphrase…", which is about *losing* a
//  passphrase, not about the file being readable by anyone at all — a
//  different risk, and this sprint's task is explicit that the wording
//  must not be the same one reworded).
//

import Foundation

enum PlainTextExportWarning {
    /// The hard-to-miss warning shown before either plaintext export
    /// format (`otpauth://` list or CXF) is produced. Deliberately names
    /// the two concrete things at risk — every account, and every
    /// account's secret key — rather than a vague "this isn't secure."
    static let text =
        "This file is not encrypted. Anyone who opens it can see every account in your vault, "
        + "including each one's secret key. Only share it with an app or person you trust, and "
        + "delete it as soon as you're done moving your accounts."

    /// A short title for the same warning, for a confirmation alert/sheet
    /// header distinct from the encrypted export's own "cannot recover
    /// this passphrase" framing.
    static let title = "This export isn't protected"
}
