//
//  EntryReorder.swift
//  FerrumAuthenticator
//
//  Sprint S7, FR-OR-2/FR-AX-1: closes the gap a prior sprint's closing
//  review flagged — `CodeListView`'s FR-OR-2 drag-to-reorder (`onDrag`/
//  `onDrop`) has no VoiceOver-accessible alternative, because a drag
//  gesture cannot be triggered by VoiceOver's touch-passthrough at all.
//  The fix `ios-platform-security`'s accessibility section calls for is a
//  per-row `.accessibilityAction(named:)` custom action — "Move up"/"Move
//  down" — that performs the exact same move `onDrag`/`onDrop` commits,
//  one step at a time instead of a live drag.
//
//  Pulled out as a plain, pure array function (same reasoning as
//  `CodeVisibility`/`EntrySearch`'s own header notes: unit-testable without
//  any SwiftUI accessibility tree to inspect) rather than inlined in
//  `CodeListView`'s accessibility-action closures. `CodeListView` calls
//  this to produce the new `displayOrder` locally, then commits it with
//  the exact same `VaultSession.reorder(orderedIds:)` call the drag
//  gesture already uses — there is only one path to the core from this
//  screen, the trigger is just different.
//

import Foundation

enum EntryReorder {
    /// Moves the entry whose `id` matches one position earlier (toward the
    /// front of the list) — a no-op if it's already first or not found at
    /// all, so a caller can invoke this unconditionally from a "Move up"
    /// accessibility action without checking bounds first.
    static func moveUp(id: String, in entries: [FfiEntry]) -> [FfiEntry] {
        move(id: id, in: entries, by: -1)
    }

    /// Moves the entry whose `id` matches one position later (toward the
    /// back of the list) — a no-op if it's already last or not found.
    static func moveDown(id: String, in entries: [FfiEntry]) -> [FfiEntry] {
        move(id: id, in: entries, by: 1)
    }

    private static func move(id: String, in entries: [FfiEntry], by offset: Int) -> [FfiEntry] {
        guard let fromIndex = entries.firstIndex(where: { $0.id == id }) else { return entries }
        let toIndex = fromIndex + offset
        guard entries.indices.contains(toIndex) else { return entries }

        var copy = entries
        // `Array.move(fromOffsets:toOffset:)` takes the *destination slot
        // before removal* — moving forward (offset > 0) needs `toIndex + 1`
        // for the same reason `CodeListView`'s own live-drag delegate does,
        // see that type's `dropEntered` for the identical adjustment.
        copy.move(
            fromOffsets: IndexSet(integer: fromIndex),
            toOffset: offset > 0 ? toIndex + 1 : toIndex
        )
        return copy
    }
}
