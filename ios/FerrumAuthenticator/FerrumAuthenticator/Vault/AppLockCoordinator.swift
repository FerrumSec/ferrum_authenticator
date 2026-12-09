//
//  AppLockCoordinator.swift
//  FerrumAuthenticator
//
//  Sprint S4: wires the app-lifecycle notifications `AutoLockController`
//  (FR-LK-2) needs, plus the switcher-privacy overlay flag (FR-LK-3) and a
//  passive screenshot-taken warning. One place for both because they share
//  the exact same `willResignActive`/`didBecomeActive` pair — the overlay
//  must flip on *before* the system snapshots the app switcher card, which
//  is also precisely when the idle-lock timer must start (or fire
//  immediately), so splitting them into two separate subscribers would
//  only risk them drifting out of sync.
//

import Combine
import Foundation
import UIKit

@MainActor
final class AppLockCoordinator: ObservableObject {
    /// FR-LK-3: true while the app switcher snapshot is about to be (or was
    /// just) taken — `RootView` swaps in a blank, branded overlay over
    /// everything while this is true, so no code or secret is ever in the
    /// snapshot.
    @Published private(set) var isPrivacyOverlayVisible = false

    /// Detection, not prevention (iOS has no screenshot-blocking API —
    /// accepted residual risk, PRD threat T-05): a passive banner the Code
    /// list or Lock screen can show, never implying capture was blocked.
    @Published private(set) var screenshotWarningVisible = false

    private let autoLock: AutoLockController
    private var cancellables: Set<AnyCancellable> = []

    init(
        settings: AppSettings,
        session: VaultSession,
        scheduler: AutoLockScheduler = DispatchAutoLockScheduler(),
        notificationCenter: NotificationCenter = .default
    ) {
        self.autoLock = AutoLockController(
            scheduler: scheduler,
            timing: { settings.autoLockTiming },
            onLock: { [weak session] in session?.lock() }
        )

        notificationCenter.publisher(for: UIApplication.willResignActiveNotification)
            .sink { [weak self] _ in self?.handleWillResignActive() }
            .store(in: &cancellables)

        notificationCenter.publisher(for: UIApplication.didBecomeActiveNotification)
            .sink { [weak self] _ in self?.handleDidBecomeActive() }
            .store(in: &cancellables)

        notificationCenter.publisher(for: UIApplication.userDidTakeScreenshotNotification)
            .sink { [weak self] _ in self?.screenshotWarningVisible = true }
            .store(in: &cancellables)
    }

    func dismissScreenshotWarning() {
        screenshotWarningVisible = false
    }

    private func handleWillResignActive() {
        // Must happen synchronously and first: the system can snapshot the
        // app switcher card immediately after this notification fires, so
        // the overlay has to already be in the view hierarchy by the time
        // this method returns.
        isPrivacyOverlayVisible = true
        autoLock.appWillResignActive()
    }

    private func handleDidBecomeActive() {
        isPrivacyOverlayVisible = false
        autoLock.appDidBecomeActive()
    }
}
