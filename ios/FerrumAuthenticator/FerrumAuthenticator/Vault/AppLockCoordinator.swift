//
//  AppLockCoordinator.swift
//  FerrumAuthenticator
//
//  Sprint S4: wires the app-lifecycle notifications `AutoLockController`
//  (FR-LK-2) needs, plus the switcher-privacy cover (FR-LK-3) and a
//  passive screenshot-taken warning. One place for both because they share
//  the exact same `willResignActive`/`didBecomeActive` pair — the cover
//  must go up *before* the system snapshots the app switcher card, which
//  is also precisely when the auto-lock policy is applied, and it must not
//  come down until the lock decision on return has been made. Splitting
//  them into two separate subscribers would only risk them drifting out of
//  sync.
//
//  2026-12-11 review fixes:
//  - `didEnterBackgroundNotification` is now observed too. A resign-active
//    caused by one of the app's own system prompts no longer locks (see
//    `AutoLockController`); really leaving the foreground still must.
//  - The cover is a `PrivacyCovering` — in production a `UIWindow` above
//    the alert level (`WindowPrivacyCover`) — instead of a published flag
//    driving a SwiftUI `.overlay` on `RootView`, which sat underneath
//    every sheet and alert the app presents.
//  - On return the order is fixed: lock decision first, cover down second.
//    And while the vault is locked, the cover stays up until nothing the
//    unlocked app had presented is still on screen: locking swaps the root
//    view to the Lock screen, which makes SwiftUI dismiss any open sheet
//    with an animation — taking the cover down at once would show, say,
//    the seed QR sheet sliding away. If something is still presented after
//    two seconds it is taken off screen and removed, and the cover waits
//    for that removal as well: UIKit does not complete it in the same turn.
//
//  2026-12-11, security review: becoming active is also when the device
//  may have changed under the app — the user is back from Settings with a
//  passcode set, or removed. `VaultSession.assessDevice()` is called here,
//  after the lock decision and before the cover is lowered, so that what
//  the Lock screen says about the vault (a passcode is needed; it cannot
//  be opened; start over) is never left over from before. The same call
//  locks a vault that was left open — on a timed auto-lock, back inside
//  the delay — if the device has no passcode any more; the cover, raised
//  on the way out, then stays up exactly as after any other lock on
//  return.
//

import Combine
import Foundation
import UIKit

/// FR-LK-3's cover, as `AppLockCoordinator` needs it. `WindowPrivacyCover`
/// is the real one; tests substitute a recording fake.
@MainActor
protocol PrivacyCovering: AnyObject {
    var isRaised: Bool { get }

    /// Whether anything the app presented modally (a sheet, an alert, a
    /// file picker) is still on screen underneath the cover — including
    /// one that is part-way through being dismissed.
    var hasModalContentBehindCover: Bool { get }

    /// Puts the cover above everything the app presents. Must be complete
    /// when it returns: it is called from the resign-active handler, and
    /// the system may snapshot the app immediately afterwards.
    func raise(appearance: AppearanceMode)

    func lower()

    /// Takes whatever `hasModalContentBehindCover` is reporting off screen
    /// before it returns, and asks for it to be removed. The removal
    /// itself is not immediate — UIKit finishes dismissing a sheet a few
    /// tenths of a second later even when told not to animate — so
    /// `hasModalContentBehindCover` can stay true for a while afterwards.
    func dismissModalContentBehindCover()
}

@MainActor
final class AppLockCoordinator: ObservableObject {
    /// Detection, not prevention (iOS has no screenshot-blocking API —
    /// accepted residual risk, PRD threat T-05): a passive banner the Code
    /// list or Lock screen can show, never implying capture was blocked.
    @Published private(set) var screenshotWarningVisible = false

    /// How often, while the vault is locked, to re-check whether the cover
    /// can come down yet. Also the least it stays up after a return to a
    /// locked vault — long enough for the Lock screen to have replaced
    /// whatever was drawn before.
    static let coverSettleInterval: TimeInterval = 0.05

    /// How many of those checks the cover waits for presented content to
    /// go away by itself (2 seconds in all) before having it removed.
    static let maximumCoverChecks = 40

    /// How many further checks (1 second in all) the cover then waits for
    /// that removal to finish — measured at up to half a second — before
    /// coming down regardless, so that a presentation UIKit never finishes
    /// dismissing cannot strand the user behind the cover. By then the
    /// content has been off screen since the removal was asked for
    /// (`PrivacyCovering.dismissModalContentBehindCover`).
    static let maximumRemovalChecks = 20

    /// What the cover is waiting for while a locked vault still has
    /// something presented underneath it.
    private enum CoverHold {
        /// For the content to go away by itself: locking removes the views
        /// that presented it, and SwiftUI dismisses their sheets.
        case forContentToLeave(checksLeft: Int)
        /// For the removal this type asked for to finish.
        case forRemovalToFinish(checksLeft: Int)
    }

    private let autoLock: AutoLockController
    private let cover: PrivacyCovering
    private let coverScheduler: AutoLockScheduler
    private let appearance: () -> AppearanceMode
    private let isVaultLocked: () -> Bool
    private let deviceMayHaveChanged: () -> Void

    private var pendingCoverCheck: AutoLockCancellable?
    private var cancellables: Set<AnyCancellable> = []

    /// FR-LK-3: true from resign-active until the cover has come back down.
    var isPrivacyCoverRaised: Bool { cover.isRaised }

    convenience init(
        settings: AppSettings,
        session: VaultSession,
        scheduler: AutoLockScheduler = DispatchAutoLockScheduler(),
        clock: AutoLockClock = ContinuousAutoLockClock(),
        cover: PrivacyCovering = WindowPrivacyCover(),
        coverScheduler: AutoLockScheduler = DispatchAutoLockScheduler(),
        notificationCenter: NotificationCenter = .default
    ) {
        self.init(
            timing: { settings.autoLockTiming },
            appearance: { settings.appearance },
            prompts: session.systemPrompts,
            isVaultLocked: { [weak session] in session?.isUnlocked != true },
            lockVault: { [weak session] in session?.lock() },
            deviceMayHaveChanged: { [weak session] in _ = session?.assessDevice() },
            scheduler: scheduler,
            clock: clock,
            cover: cover,
            coverScheduler: coverScheduler,
            notificationCenter: notificationCenter
        )
    }

    /// The seam tests use: the same wiring as above with the session and
    /// settings reduced to the four things this type needs from them.
    init(
        timing: @escaping () -> AutoLockTiming,
        appearance: @escaping () -> AppearanceMode,
        prompts: SelfInitiatedPromptTracker,
        isVaultLocked: @escaping () -> Bool,
        lockVault: @escaping () -> Void,
        deviceMayHaveChanged: @escaping () -> Void = {},
        scheduler: AutoLockScheduler,
        clock: AutoLockClock,
        cover: PrivacyCovering,
        coverScheduler: AutoLockScheduler,
        notificationCenter: NotificationCenter
    ) {
        self.autoLock = AutoLockController(
            scheduler: scheduler,
            clock: clock,
            prompts: prompts,
            timing: timing,
            onLock: lockVault
        )
        self.cover = cover
        self.coverScheduler = coverScheduler
        self.appearance = appearance
        self.isVaultLocked = isVaultLocked
        self.deviceMayHaveChanged = deviceMayHaveChanged

        notificationCenter.publisher(for: UIApplication.willResignActiveNotification)
            .sink { [weak self] _ in self?.handleWillResignActive() }
            .store(in: &cancellables)

        notificationCenter.publisher(for: UIApplication.didEnterBackgroundNotification)
            .sink { [weak self] _ in self?.handleDidEnterBackground() }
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
        // the cover has to be up by the time this method returns. This is
        // unconditional — the app's own Face ID/passcode/camera prompt
        // raises it too; only the *lock* is held back for those.
        raiseCover()
        autoLock.appWillResignActive()
    }

    private func handleDidEnterBackground() {
        raiseCover()
        autoLock.appDidEnterBackground()
    }

    private func handleDidBecomeActive() {
        // Lock first (if the idle delay ran out while away), and only then
        // touch the cover.
        autoLock.appDidBecomeActive()
        // The user may be coming back from Settings: a passcode set or
        // removed, Face ID re-enrolled. Whatever the Lock screen was
        // saying about the vault is read again now — after the lock
        // decision and before the cover comes down, so a stale verdict is
        // never shown. A vault that is still open is looked at for one
        // thing only, whether the device still has a passcode, and is
        // locked here and now if it has not; the cover then waits, below,
        // as it does after any lock.
        deviceMayHaveChanged()
        lowerCoverOnceNothingLockedCanShow()
    }

    // MARK: Privacy cover

    private func raiseCover() {
        cancelPendingCoverCheck()
        cover.raise(appearance: appearance())
    }

    private func lowerCoverOnceNothingLockedCanShow() {
        cancelPendingCoverCheck()
        guard cover.isRaised else { return }
        guard isVaultLocked() else {
            // Unlocked: what is behind the cover is what the user was
            // looking at and is still allowed to see.
            cover.lower()
            return
        }
        holdCover(.forContentToLeave(checksLeft: Self.maximumCoverChecks))
    }

    private func holdCover(_ hold: CoverHold) {
        pendingCoverCheck = coverScheduler.schedule(after: Self.coverSettleInterval) { [weak self] in
            guard let self else { return }
            self.pendingCoverCheck = nil
            guard self.cover.hasModalContentBehindCover else {
                self.cover.lower()
                return
            }
            switch hold {
            case .forContentToLeave(let checksLeft) where checksLeft > 1:
                self.holdCover(.forContentToLeave(checksLeft: checksLeft - 1))
            case .forContentToLeave:
                // It has not left by itself. Have it taken off screen and
                // removed — and keep the cover up while UIKit finishes,
                // which it does not do within the same turn.
                self.cover.dismissModalContentBehindCover()
                self.holdCover(.forRemovalToFinish(checksLeft: Self.maximumRemovalChecks))
            case .forRemovalToFinish(let checksLeft) where checksLeft > 1:
                self.holdCover(.forRemovalToFinish(checksLeft: checksLeft - 1))
            case .forRemovalToFinish:
                // Still reported as presented, but off screen since the
                // removal was asked for.
                self.cover.lower()
            }
        }
    }

    private func cancelPendingCoverCheck() {
        pendingCoverCheck?.cancel()
        pendingCoverCheck = nil
    }
}
