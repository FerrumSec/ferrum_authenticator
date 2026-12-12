//
//  EntryFieldLimit.swift
//  FerrumAuthenticator
//
//  The length limits on an account's four text fields (owner's decisions,
//  2026-12-11; `FORMAT.md` §3a, "Length limits"), as the screens that type
//  or edit one of them apply them: Enter setup key and Edit account.
//
//  The core enforces these limits at every way in and refuses a longer
//  field outright. This type is not a second enforcement. It is what lets a
//  form say so *under the field, while it is being typed*, and keep its
//  Continue or Save button off, instead of taking the text to the core and
//  coming back with a refusal — and it is the reason no field is ever cut:
//  a secret key shortened to fit gives wrong codes, and a shortened name
//  loses what was pasted. A text over its limit stays in the field, whole,
//  with a sentence under it.
//
//  All counting is here, and it is the core's counting:
//
//  - **A character is one Unicode scalar value** — what Rust's
//    `str::chars` counts. Not `String.count`, which counts what a person
//    would call a letter (a flag is one of those and two scalar values; a
//    family emoji is one and seven), so a field measured that way would
//    let through text the core refuses. Nothing is trimmed or normalised
//    before counting.
//  - **The secret key** is typed with spaces, lower case and sometimes `=`
//    padding, and stored without them. What counts is what is stored: the
//    characters that are neither whitespace nor `=`. "Whitespace" is what
//    the core strips — Unicode's `White_Space` property, the twenty-five
//    code points listed in `isWhitespaceToTheCore`. The tests hold the
//    list to the real core for every code point up to U+30FF
//    (`EntryFieldLimitCoreTests`) and to the system's own Unicode tables
//    for every code point there is (`EntryFieldLimitTests`).
//  - **An edit** is refused only for a field it changes: a field handed
//    back exactly as it is stored is not measured at all, so an account
//    that already holds a longer text (written before the limits existed)
//    can still have its other fields changed, and that one shortened.
//    "Exactly" is the core's comparison too — the same scalar values in
//    the same order — and not Swift's `==`, which calls `é` and `e` + a
//    combining accent equal.
//
//  Nothing here reads what the text says, decodes a key or parses anything
//  (invariant I3). It counts.
//
//  The one known place this is stricter than the core: a key typed as
//  several *padded* Base32 blocks one after another (`MY======MY======…`)
//  can hold more than 1,024 letters and still decode to 640 bytes or
//  fewer, which the core takes. Telling that apart needs the key decoded,
//  which is the core's job; no real setup key is written that way, and
//  `FORMAT.md` §3a gives this rule for a field in front of the format.
//
//  The last part of this file is for the refusals that do not come from a
//  typed field — a scanned code, a link, a draft being saved: which field
//  the core's fixed refusal text names. The text is compared whole and is
//  never shown (I2); the mappers that call this say it in their own words.
//

import Foundation

/// One of the four text fields of an account that have a length limit.
enum EntryFieldLimit: CaseIterable, Equatable, Sendable {
    case issuer
    case account
    case note
    case secretKey

    /// The most characters this field may have (`FORMAT.md` §3a).
    var maximum: Int {
        switch self {
        case .issuer, .account:
            return 255
        case .note:
            return 4_096
        case .secretKey:
            return 1_024
        }
    }

    // MARK: Counting

    /// How many characters of `text` count toward this field's limit, as
    /// the core counts them: every Unicode scalar value — and, for the
    /// secret key, every one that is neither whitespace nor `=`.
    func count(of text: String) -> Int {
        var counted = 0
        for scalar in text.unicodeScalars where counts(scalar) {
            counted += 1
        }
        return counted
    }

    /// Whether `text` has more characters than this field may. Stops
    /// counting one past the limit, however long the text is.
    func isTooLong(_ text: String) -> Bool {
        var room = maximum
        for scalar in text.unicodeScalars where counts(scalar) {
            if room == 0 {
                return true
            }
            room -= 1
        }
        return false
    }

    /// The same for a field that may be absent: no text is never too long.
    func isTooLong(_ text: String?) -> Bool {
        guard let text else { return false }
        return isTooLong(text)
    }

    /// Whether the core accepts `new` in place of `stored` for this field
    /// of an existing account (`VaultHandle.updateEntry`): unchanged is
    /// always accepted, however long it already is; changed has to be
    /// within the limit.
    func allowsEdit(to new: String?, from stored: String?) -> Bool {
        if Self.isSameText(new, stored) {
            return true
        }
        return !isTooLong(new)
    }

    /// Whether two field values are the same text to the core: both
    /// absent, or the same scalar values in the same order. An absent
    /// field and an empty one are different.
    static func isSameText(_ first: String?, _ second: String?) -> Bool {
        switch (first, second) {
        case (nil, nil):
            return true
        case let (first?, second?):
            return first.unicodeScalars.elementsEqual(second.unicodeScalars)
        default:
            return false
        }
    }

    private func counts(_ scalar: Unicode.Scalar) -> Bool {
        switch self {
        case .issuer, .account, .note:
            return true
        case .secretKey:
            return scalar != "=" && !Self.isWhitespaceToTheCore(scalar)
        }
    }

    /// What the core removes from a typed key before reading it: the
    /// Unicode `White_Space` property (Rust's `char::is_whitespace`). The
    /// list is written out so that it cannot differ with the version of
    /// Unicode an iPhone happens to carry.
    static func isWhitespaceToTheCore(_ scalar: Unicode.Scalar) -> Bool {
        switch scalar.value {
        case 0x0009...0x000D, 0x0020, 0x0085, 0x00A0, 0x1680, 0x2000...0x200A,
             0x2028, 0x2029, 0x202F, 0x205F, 0x3000:
            return true
        default:
            return false
        }
    }

    // MARK: What a form hands to the core

    /// An optional field (the issuer, the note) as both forms hand it to
    /// the core: absent when nothing but whitespace was typed, and
    /// otherwise every character as typed. The limit is measured on this
    /// value — what the core is actually given — not on the field's text.
    static func optionalText(_ typed: String) -> String? {
        typed.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? nil : typed
    }

    /// Enter setup key: which of the three typed fields are over their
    /// limits, in the order the form shows them. Continue stays off while
    /// there is one.
    static func fieldsOverLimit(issuer: String, account: String, secretKey: String) -> [EntryFieldLimit] {
        var over: [EntryFieldLimit] = []
        if EntryFieldLimit.issuer.isTooLong(optionalText(issuer)) {
            over.append(.issuer)
        }
        if EntryFieldLimit.account.isTooLong(account) {
            over.append(.account)
        }
        if EntryFieldLimit.secretKey.isTooLong(secretKey) {
            over.append(.secretKey)
        }
        return over
    }

    /// Edit account: which of the three fields the core would refuse to
    /// save, given what is typed and what the account holds now, in the
    /// order the form shows them. Save stays off while there is one. A
    /// field that is as it was stored is never among them, however long.
    static func fieldsRefused(
        issuer: String,
        account: String,
        note: String,
        storedIssuer: String?,
        storedAccount: String,
        storedNote: String?
    ) -> [EntryFieldLimit] {
        var refused: [EntryFieldLimit] = []
        if !EntryFieldLimit.issuer.allowsEdit(to: optionalText(issuer), from: storedIssuer) {
            refused.append(.issuer)
        }
        if !EntryFieldLimit.account.allowsEdit(to: account, from: storedAccount) {
            refused.append(.account)
        }
        if !EntryFieldLimit.note.allowsEdit(to: optionalText(note), from: storedNote) {
            refused.append(.note)
        }
        return refused
    }

    // MARK: What a form says

    /// The sentence shown under a field that is over its limit.
    var tooLongMessage: String {
        switch self {
        case .issuer:
            return "Issuer can be at most 255 characters."
        case .account:
            return "Account name can be at most 255 characters."
        case .note:
            return "Note can be at most 4,096 characters."
        case .secretKey:
            return "This key is too long. A setup key has at most 1,024 characters."
        }
    }

    // MARK: The core's own refusals

    /// Which field the core refused as too long, from the fixed text it
    /// refuses with (`FfiParseError.Malformed` from `parseOtpauth` and
    /// `validateManualEntry`, `FfiVaultError.Malformed` from `addEntry`
    /// and `updateEntry`) — or `nil` for any other text.
    ///
    /// The whole text has to match. It is only ever compared: nothing of
    /// it is shown or kept (I2). `EntryFieldLimitCoreTests` gets each of
    /// the four out of the real core, so a change of wording there fails a
    /// test here instead of quietly sending these back to the generic
    /// message.
    static func named(inCoreRefusal text: String) -> EntryFieldLimit? {
        allCases.first { $0.coreRefusal.utf8.elementsEqual(text.utf8) }
    }

    private var coreRefusal: String {
        switch self {
        case .issuer:
            return "the issuer is longer than 255 characters"
        case .account:
            return "the account name is longer than 255 characters"
        case .note:
            return "the note is longer than 4,096 characters"
        case .secretKey:
            return "the secret is longer than 1,024 Base32 characters (640 bytes)"
        }
    }
}
