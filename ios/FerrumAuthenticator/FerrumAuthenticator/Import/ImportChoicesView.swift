//
//  ImportChoicesView.swift
//  FerrumAuthenticator
//
//  "Choose which to keep" — the `s10` "10 Import choices" artboard, read
//  live via the Quar MCP tools. An import found accounts the vault already
//  has, with something the vault's entries have not got, and imported
//  nothing (owner's decision, 2026-12-12; `ImportChoices.swift`). This
//  screen asks, one card per account:
//
//  - the account as the code list shows it (avatar, issuer, account name —
//    one line each): the iPhone's entry, found by the conflict's `entryId`
//    (`PhoneEntries`), not the names the conflict carries;
//  - under "This iPhone" and "The file", a row for each setting the core
//    says the file offers (`differs`) — never a row this screen worked out
//    for itself;
//  - a three-way choice, "This iPhone" unless the user says otherwise. The
//    column the choice would not keep is dimmed.
//
//  "Set all" in the title bar sets every card at once. Under the list:
//  what the import will do with the accounts it has no question about, and
//  that nothing changes until the user taps Import — which is true: the
//  core has changed neither the vault nor its file.
//
//  How it ends, and who is told (`WaitingImport.onEnd`, the screen that
//  started the import, which shows the result exactly as it would for an
//  import that asked nothing). **None of it is decided here.** This file
//  reports two facts to `WaitingImports` — where this screen's route is in
//  the path, and whether the screen is on screen — when it appears, when
//  it disappears, whenever the path changes and whenever the holder has
//  moved the import on, and does the one thing it can be told to do: take
//  its own route off the path, if that route is the last thing in it
//  (`NavigationPath.removeIfOnTop`). It never pops by count, and never
//  pops anything else.
//
//  - **Import**: `WaitingImports.resolve` — `VaultSession.resolveImport`,
//    off the main actor, with one choice per account in the accounts'
//    order. While it runs the button shows progress and the choices and
//    "Set all" are off. The Back button is hidden, which also turns off
//    the swipe back; and the sheet this screen may be in (Settings) cannot
//    be swiped away: the resolve holds that sheet's lock while it is out
//    (`SheetDismissalLock`; the modifier itself is on the sheet's root,
//    in `SettingsView`, not on this pushed screen). What is *not* ruled
//    out is another screen being pushed over this one meanwhile (a link
//    opened from another app): the import is then carried out all the
//    same and the starting screen is told; this screen leaves when it is
//    next on top, and the screen over it is not touched.
//  - **Back** — the button, the swipe, a pop past this screen, the sheet
//    this screen is in being dismissed: the import is dropped in the
//    core, nothing is imported, nothing is said.
//  - **A resolve that fails**: the screen goes and the starting screen says
//    why (`ImportChoicesText.failure`). The one failure that is not this
//    import's own — something else changed the vault while this screen was
//    up, so the questions are no longer about the vault as it is — comes
//    back from the core as `NoImportWaiting` and is said the same way.
//  - **A lock**: the import is wiped in the core by the lock, and what
//    this screen was drawn from is wiped with every other holder
//    (`VaultSession.lock()`). The screen is then empty, as Confirm entry is
//    when its draft goes, and the Lock screen replaces it. A resolve that
//    comes back after a lock, or into a later opening of the vault, is
//    discarded like every late result (`requireStill`).
//  - **Another screen pushed on top** — an `otpauth://` link opened from
//    another app lands on Confirm entry wherever the user is. This screen
//    cannot know whether it will be come back to (Confirm entry's Save and
//    Cancel both return to the code list), and an import left waiting in
//    the core is a file's worth of seeds held for nobody. So being covered
//    drops the import in the core at once. If the user does come back —
//    really back: this screen on screen and its route on top, not a swipe
//    that has only begun — it says the import was interrupted, and goes.
//  - **Never shown at all**: the route was pushed and something else was
//    pushed over it in the same breath, or the path was reset before this
//    screen appeared. Nothing in this file runs then. `ImportView`, which
//    owns the holder, settles every import against the path whenever the
//    path changes, and the holder drops in the core whatever is left when
//    it goes away itself (`WaitingImports`).
//
//  Not in the design, and this shell's own: at the accessibility text
//  sizes the three columns of a card do not fit side by side, so each
//  setting is written as two lines ("This iPhone: 6", "The file: 8"), the
//  three choices are stacked, and the lines under the list scroll with it
//  instead of staying above the button (FR-AX-2).
//

import SwiftUI

struct ImportChoicesView: View {
    let token: SecretToken
    @Binding var path: NavigationPath
    @ObservedObject var waitingImports: WaitingImports
    /// The lock of the sheet this screen is in, if it is in one.
    var sheetLock: SheetDismissalLock?

    var body: some View {
        Group {
            if let waiting = waitingImports.value(for: token) {
                ImportChoicesContent(
                    token: token, waiting: waiting, path: $path, waitingImports: waitingImports,
                    sheetLock: sheetLock
                )
            } else {
                // What this screen was drawn from is gone: the vault
                // locked, and the Lock screen is about to replace it — or
                // the screen has been left, and is on its way out.
                FerrumTheme.background.ignoresSafeArea()
            }
        }
        .navigationTitle(ImportChoicesText.title)
        .navigationBarTitleDisplayMode(.inline)
    }
}

/// The screen itself, for an import that is there.
private struct ImportChoicesContent: View {
    let token: SecretToken
    let waiting: WaitingImport
    @Binding var path: NavigationPath
    @ObservedObject var waitingImports: WaitingImports
    let sheetLock: SheetDismissalLock?

    @EnvironmentObject private var session: VaultSession
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize

    @State private var selection: ImportChoiceSelection
    /// Import has been tapped. (Only what the button shows goes by this;
    /// whether an import is being carried out is the holder's to say.)
    @State private var importWasTapped = false

    /// This screen's own entry in the path: the only thing in it this
    /// screen ever takes off.
    private var route: ImportChoicesRoute { ImportChoicesRoute(token: token) }

    /// Where the holder has the import: being chosen about, being carried
    /// out, dropped, or ended.
    private var phase: WaitingImports.Phase? { waitingImports.phase(of: token) }
    /// A resolve is running.
    private var isImporting: Bool { phase == .importing }
    /// Import has been tapped and there is nothing to choose any more —
    /// from the tap until the screen has gone, or until there is something
    /// to choose again. The button shows progress and the choices are off.
    /// (Not simply "nothing to choose": on the way Back the import is
    /// dropped while the screen is still sliding away, and it should not
    /// dim as it goes. Whether a tap does anything is the holder's to say
    /// in any case — `beginResolve`.)
    private var showsProgress: Bool { importWasTapped && phase != .choosing }

    init(
        token: SecretToken, waiting: WaitingImport, path: Binding<NavigationPath>, waitingImports: WaitingImports,
        sheetLock: SheetDismissalLock?
    ) {
        self.token = token
        self.waiting = waiting
        _path = path
        self.waitingImports = waitingImports
        self.sheetLock = sheetLock
        _selection = State(initialValue: ImportChoiceSelection(questions: waiting.conflicts.count))
    }

    private var usesStackedLayout: Bool {
        dynamicTypeSize.isAccessibilitySize
    }

    var body: some View {
        // The phone's entries by id, once for the whole list: each card
        // finds the account it is about without a search of its own.
        let phoneEntries = PhoneEntries(session.entries)
        ScrollView {
            // Lazy: a file can ask about hundreds of accounts — an old
            // backup imported onto the phone it was made on asks about
            // every account that has changed since — and only the cards
            // on screen are built.
            LazyVStack(alignment: .leading, spacing: 12) {
                Text(ImportChoicesText.subtitle(questions: waiting.conflicts.count))
                    .font(.subheadline)
                    .foregroundStyle(FerrumTheme.secondaryText)
                    // As many lines as it needs, said outright: the cards
                    // under it can hold names far wider than the screen.
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.bottom, 4)

                // By position, everywhere: several conflicts can name the
                // same entry on the phone (the file then holds that
                // account more than once), so `entryId` tells no two cards
                // apart — not here, not in the choices, not in the
                // identifiers a UI test finds them by.
                ForEach(Array(waiting.conflicts.enumerated()), id: \.offset) { index, conflict in
                    ImportConflictCard(
                        position: index,
                        conflict: conflict,
                        onPhone: phoneEntries.entry(for: conflict),
                        choice: selection.choice(at: index),
                        stacked: usesStackedLayout,
                        onChoose: { selection.choose($0, at: index) }
                    )
                }

                if usesStackedLayout {
                    footerNote
                        .padding(.top, 8)
                }
            }
            .padding()
            .disabled(showsProgress)
        }
        .background(FerrumTheme.background.ignoresSafeArea())
        .safeAreaInset(edge: .bottom, spacing: 0) {
            VStack(spacing: 14) {
                if !usesStackedLayout {
                    footerNote
                }
                Button {
                    importTapped()
                } label: {
                    if showsProgress {
                        ProgressView().tint(FerrumTheme.onAccent)
                    } else {
                        Text(ImportChoicesText.importButton)
                    }
                }
                .buttonStyle(FerrumPrimaryButtonStyle())
                .disabled(showsProgress)
            }
            .padding(.horizontal)
            .padding(.top, 12)
            .padding(.bottom, 8)
            // Opaque, down to the bottom edge: the cards scroll under the
            // button, not through it.
            .background(FerrumTheme.background)
        }
        // While the import is being carried out there is no going back:
        // no Back button — which also turns off the swipe back. (And no
        // swiping away the sheet this screen may be in: the resolve holds
        // that sheet's lock while it is out — `importTapped`.)
        .navigationBarBackButtonHidden(isImporting)
        .toolbar {
            // One item, kept out of the shared "Liquid Glass" background
            // iOS 26 would otherwise draw behind it and wash its accent
            // colour out — the same opt-out as the code list's two buttons.
            if #available(iOS 26.0, *) {
                ToolbarItemGroup(placement: .navigationBarTrailing) {
                    setAllMenu
                }
                .sharedBackgroundVisibility(.hidden)
            } else {
                ToolbarItem(placement: .navigationBarTrailing) {
                    setAllMenu
                }
            }
        }
        // The two facts the holder decides from, each time either may
        // have changed: whether this screen is on screen, and where its
        // route is in the path.
        .onAppear {
            act(on: waitingImports.appeared(token, place: path.place(of: route)))
        }
        .onDisappear {
            act(on: waitingImports.disappeared(token, place: path.place(of: route)))
        }
        .onChange(of: path) { _, newPath in
            act(on: waitingImports.settle(token, place: newPath.place(of: route)))
        }
        // And whenever the holder has moved the import on by itself —
        // `ImportView` settles it too, and may get there first: this
        // screen then still has to be told whether it is to go.
        .onChange(of: phase) { _, _ in
            act(on: waitingImports.settle(token, place: path.place(of: route)))
        }
    }

    private var setAllMenu: some View {
        Menu {
            ForEach(ImportChoicesText.choicesInOrder, id: \.self) { choice in
                Button(ImportChoicesText.label(for: choice)) {
                    selection.setAll(choice)
                }
            }
        } label: {
            Text(ImportChoicesText.setAll)
                .font(.callout.weight(.semibold))
                .foregroundStyle(FerrumTheme.accent)
        }
        .disabled(showsProgress)
        .accessibilityLabel(ImportChoicesText.setAll)
        .accessibilityHint("Sets the same choice for every account")
    }

    private var footerNote: some View {
        VStack(spacing: 2) {
            ForEach(ImportChoicesText.footerLines(rest: waiting.rest), id: \.self) { line in
                Text(line)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .font(.footnote)
        .foregroundStyle(ImportChoicesPalette.footerNote)
        .multilineTextAlignment(.center)
        .frame(maxWidth: .infinity)
        .accessibilityElement(children: .combine)
    }

    // MARK: What this screen does with its own route

    /// The one thing the holder can ask of this screen: to go, by taking
    /// its own route off the path — and only if that route is the last
    /// thing in it.
    private func act(on settle: WaitingImports.Settle) {
        if settle == .removeOwnRoute {
            path.removeIfOnTop(route)
        }
    }

    private func importTapped() {
        importWasTapped = true
        let choices = selection.choices
        Task {
            // Off the main actor, inside; a second tap finds the import
            // already being carried out and does nothing.
            await waitingImports.resolve(token, choices: choices, in: session, keeping: sheetLock)
            act(on: waitingImports.settle(token, place: path.place(of: route)))
        }
    }
}
