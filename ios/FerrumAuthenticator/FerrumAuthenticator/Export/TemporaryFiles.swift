//
//  TemporaryFiles.swift
//  FerrumAuthenticator
//
//  2026-12-26. Ferrum itself writes nothing to its temporary folder, but
//  the system may: `.fileExporter` has to put the document somewhere
//  before the save sheet can offer it, and for a plain-text export that is
//  every account's secret in the clear. Whether it does, and whether it
//  cleans up after a cancelled save or a killed app, is not documented and
//  has not been seen on a phone — so the folder is emptied here either way:
//
//  - at launch, for what an earlier run left behind;
//  - as soon as a save sheet reports its result;
//  - when a save sheet goes away without reporting one;
//  - when the vault locks.
//
//  The last two wait `saveGrace` first if a save sheet is, or has just
//  been, up: the user may have tapped Save and left at once, and the file
//  must not be pulled out from under that save. The app asks the system
//  for the time to do it after leaving the foreground; if it is suspended
//  or killed all the same, the next return or launch does it.
//
//  What is left: with a timed auto-lock, leaving the app with the save
//  sheet still up does not lock, and so removes nothing — the user may
//  come back and tap Save. Until the app next runs, and for good if it
//  never does, whatever the system had written stays in its own folder.
//
//  Removing a file is not overwriting it; on flash storage nothing an app
//  does would be. The files are gone from the file system, no more.
//

import SwiftUI
import UIKit

@MainActor
final class TemporaryFiles {
    /// How long a save the user may just have asked for is given to finish.
    static let saveGrace: TimeInterval = 5

    /// The app's own temporary folder.
    static func system() -> TemporaryFiles {
        #if DEBUG
        // The app that hosts the unit tests: its session can lock in the
        // middle of a run, and the tests keep their vaults in this folder.
        if ProcessInfo.processInfo.environment.keys.contains(where: { $0.hasPrefix("XCTest") }) {
            return TemporaryFiles(directory: nil)
        }
        #endif
        return TemporaryFiles(directory: FileManager.default.temporaryDirectory)
    }

    /// Keeps the app running for a moment after it leaves the foreground;
    /// what it returns says that the time is no longer needed.
    typealias RunningTime = @MainActor () -> (@MainActor () -> Void)

    /// `nil`: nothing is ever removed. That is what a `VaultSession` gets
    /// unless told otherwise, so that a test's session cannot empty the
    /// folder the other tests keep their vaults in.
    private let directory: URL?
    private let scheduler: AutoLockScheduler
    private let runningTime: RunningTime

    private var isSaveSheetUp = false
    private var pending: (work: AutoLockCancellable, endRunningTime: @MainActor () -> Void)?

    init(
        directory: URL?,
        scheduler: AutoLockScheduler = DispatchAutoLockScheduler(),
        runningTime: @escaping RunningTime = BackgroundRunningTime.begin
    ) {
        self.directory = directory
        self.scheduler = scheduler
        self.runningTime = runningTime
    }

    /// Removes everything in the folder, not the folder itself. One item
    /// that cannot be removed does not keep the others.
    func empty() {
        cancelPending()
        guard let directory else { return }
        let names = (try? FileManager.default.contentsOfDirectory(atPath: directory.path)) ?? []
        for name in names {
            try? FileManager.default.removeItem(at: directory.appendingPathComponent(name))
        }
    }

    /// A save sheet is going up. Whatever was still to be removed waits
    /// for this one: its document may be in the folder already.
    func saveSheetOpened() {
        cancelPending()
        isSaveSheetUp = true
    }

    /// The save sheet has gone, or the screen that put it up has. That is
    /// not yet word that the save is over (`saveSheetFinished`).
    func saveSheetClosed() {
        guard isSaveSheetUp else { return }
        isSaveSheetUp = false
        emptySoon()
    }

    /// The save sheet has said how it ended: the file is where the user
    /// wanted it, or is not going to be.
    func saveSheetFinished() {
        isSaveSheetUp = false
        empty()
    }

    func vaultLocked() {
        if isSaveSheetUp || pending != nil {
            emptySoon()
        } else {
            empty()
        }
    }

    /// Once `saveGrace` has passed — counted from the first time this is
    /// asked for: a second lock does not put it off.
    private func emptySoon() {
        guard directory != nil, pending == nil else { return }
        let endRunningTime = runningTime()
        let work = scheduler.schedule(after: Self.saveGrace) { [weak self] in
            // Main queue: `DispatchAutoLockScheduler`.
            MainActor.assumeIsolated { self?.empty() }
        }
        pending = (work, endRunningTime)
    }

    private func cancelPending() {
        guard let pending else { return }
        self.pending = nil
        pending.work.cancel()
        pending.endRunningTime()
    }
}

/// One background task, ended once: by whoever asked for it, or by the
/// system running out of patience.
@MainActor
final class BackgroundRunningTime {
    private var id = UIBackgroundTaskIdentifier.invalid

    static func begin() -> (@MainActor () -> Void) {
        let time = BackgroundRunningTime()
        time.id = UIApplication.shared.beginBackgroundTask(withName: "Empty temporary files") {
            time.end()
        }
        return { time.end() }
    }

    private func end() {
        guard id != .invalid else { return }
        let ending = id
        id = .invalid
        UIApplication.shared.endBackgroundTask(ending)
    }
}

extension View {
    /// Tells `files` when this view's `.fileExporter` goes up and away.
    /// Its completion handler calls `saveSheetFinished()` itself.
    func reportingSaveSheet(isUp: Bool, to files: TemporaryFiles) -> some View {
        onChange(of: isUp) { _, isUp in
            if isUp {
                files.saveSheetOpened()
            } else {
                files.saveSheetClosed()
            }
        }
        .onDisappear {
            if isUp {
                files.saveSheetClosed()
            }
        }
    }
}
