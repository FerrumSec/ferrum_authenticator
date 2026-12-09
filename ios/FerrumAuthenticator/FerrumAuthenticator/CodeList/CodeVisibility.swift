//
//  CodeVisibility.swift
//  FerrumAuthenticator
//
//  Sprint S4, FR-CD-3: the one-line decision `CodeRowView` renders around —
//  pulled out of the view itself so it's a plain, unit-testable function
//  rather than logic only reachable by inspecting SwiftUI view state.
//

import Foundation

enum CodeVisibility {
    /// A row is masked exactly when the "hide codes until tapped" setting
    /// is on and this specific row hasn't been revealed yet this
    /// appearance — never persisted across appearances, matching "hidden
    /// until tapped," not "tapped once, ever."
    static func isMasked(hideUntilTapped: Bool, isRevealed: Bool) -> Bool {
        hideUntilTapped && !isRevealed
    }

    /// What a masked row shows instead of digits — bullets only, so
    /// nothing derived from the real code (not even its length pattern
    /// beyond "six characters") is ever rendered.
    static func maskedDisplayText() -> String {
        "\u{2022} \u{2022} \u{2022} \u{2022} \u{2022} \u{2022}"
    }
}
