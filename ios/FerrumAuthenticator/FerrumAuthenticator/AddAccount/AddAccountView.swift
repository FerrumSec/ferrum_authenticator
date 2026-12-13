//
//  AddAccountView.swift
//  FerrumAuthenticator
//
//  Sprint S3, FR-AC-1/FR-AC-2 (`s4` "Add account" artboard): the two ways to
//  add an account — scan a QR code, or enter one by hand. Neither path
//  writes anything to the vault from this screen; both end on Confirm
//  entry (FR-AC-5), which is the only place `VaultSession.addEntry` is
//  called.
//
//  Sprint S5: the reference design's "Import from another app" row, left
//  out through S4 because the Import screen didn't exist yet, is added
//  back here now that it does — this matches the PRD's own "Export and
//  restore on a new phone" flow literally ("On the new phone: install,
//  finish onboarding, then Add, Import and choose the file"). Pushed via
//  the shared `BackupFlowRoute` (see that file's doc comment), same
//  destination Settings' BACKUP section links to.
//
//  Sprint S4 design cross-check (`s4`, read live via Quar MCP): fixed two
//  real deviations from S3's no-design-access build — the "Point the
//  camera..." caption samples as `#e9eef4` (titleText), not secondary
//  gray, and the viewfinder card has its own slightly darker background
//  (`#0a0e13`) plus a `#1f2833` border that S3's version had neither of.
//  The "Enter setup key"/"Import" rows' icon containers (small `#141b24`
//  squares behind each glyph) were also added for the same reason. No
//  exported Quar asset exists for the pencil/edit glyph itself (only
//  Face ID, viewfinder corners, copy, download, exchange, vault-file,
//  google-auth, plain-list, add-plus, and checkmark were ever exported —
//  see `assets/README.md`), so the SF Symbol substitute S3 chose stays.
//
//  Design-fidelity pass (`s4_import` re-checked live via Quar MCP): the
//  Import row's copy and icon had drifted — title/subtitle are
//  "Import from another app" / "Google, Aegis, 2FAS, Ente, Proton" (not
//  "Import" / "From a Ferrum backup or another app"), and the icon is the
//  exported `download.svg` ("Download icon" group inside `s4_import`,
//  `DownloadIcon` imageset), not the SF Symbol `tray.and.arrow.down.fill`.
//

import AVFoundation
import SwiftUI

enum CameraAuthorizationState: Equatable {
    case checking
    case needsExplanation
    case authorized
    case denied

    /// Raises the system camera-permission alert and reports the answer.
    ///
    /// That alert is drawn by iOS outside this process, so the app resigns
    /// active while it is up — which the default "Immediately" auto-lock
    /// used to answer by locking the vault and throwing the user out of
    /// Add account. Counting it as a self-initiated prompt for exactly as
    /// long as it is on screen is what tells `AutoLockController` not to.
    /// Shared by both scanner screens (Add account and the Google
    /// Authenticator import).
    ///
    /// `request` is the system call itself; it is a parameter only so a
    /// test can stand in for an alert nobody is there to answer.
    @MainActor
    static func requestAccess(
        tracking prompts: SelfInitiatedPromptTracker,
        using request: @MainActor () async -> Bool = { await AVCaptureDevice.requestAccess(for: .video) }
    ) async -> CameraAuthorizationState {
        let granted = await prompts.withPrompt {
            await request()
        }
        return granted ? .authorized : .denied
    }
}

/// Every screen in the add-account flow (Add account itself, manual entry,
/// and Confirm entry) is pushed onto one shared `NavigationPath` owned by
/// `CodeListView`, so Confirm entry's Save/Cancel can pop all the way back
/// to the Code list in one step regardless of which path (scan or manual)
/// got there.
///
/// `confirm` carries a token, not the account. The draft it names holds
/// the account's secret, and a navigation path is not somewhere a lock
/// can reach: it is SwiftUI's own storage, kept for as long as SwiftUI
/// likes. The draft itself waits in `PendingEntryDrafts`.
enum AddAccountRoute: Hashable {
    case addAccount
    case manualEntry
    case confirm(SecretToken)
}

struct AddAccountView: View {
    @Binding var path: NavigationPath

    /// The session's prompt tracker, for the camera-permission alert (see
    /// `CameraAuthorizationState.requestAccess`). Passed in rather than
    /// read from the session in the environment: this screen never reads
    /// or writes the vault itself and has no reason to observe it.
    let systemPrompts: SelfInitiatedPromptTracker

    @EnvironmentObject private var pendingDrafts: PendingEntryDrafts

    @State private var cameraAuthorization: CameraAuthorizationState = .checking
    @State private var scanErrorMessage: String?
    @State private var isProcessingScan = false

    var body: some View {
        ScrollView {
            VStack(spacing: 20) {
                scannerCard

                NavigationLink(value: AddAccountRoute.manualEntry) {
                    AddAccountRow(
                        systemImage: "square.and.pencil",
                        title: "Enter setup key",
                        subtitle: "Type the secret by hand"
                    )
                }

                NavigationLink(value: BackupFlowRoute.importFlow) {
                    AddAccountRow(
                        imageAsset: "DownloadIcon",
                        title: "Import from another app",
                        subtitle: "Google, Aegis, 2FAS, Ente, Proton"
                    )
                }

                Text("The camera only reads QR codes. Frames never leave this device.")
                    .font(.footnote)
                    .foregroundStyle(FerrumTheme.secondaryText)
                    .multilineTextAlignment(.center)
                    .padding(.horizontal)
            }
            .padding()
        }
        .background(FerrumTheme.background.ignoresSafeArea())
        .navigationTitle("Add account")
        .navigationBarTitleDisplayMode(.inline)
        .onAppear(perform: checkCameraAuthorization)
    }

    @ViewBuilder
    private var scannerCard: some View {
        ZStack {
            RoundedRectangle(cornerRadius: 20)
                .fill(FerrumTheme.viewfinderBackground)
                .overlay(RoundedRectangle(cornerRadius: 20).strokeBorder(FerrumTheme.cardStroke, lineWidth: 1))

            switch cameraAuthorization {
            case .checking:
                ProgressView()

            case .needsExplanation:
                cameraExplanationCard

            case .authorized:
                QRScannerView(onCode: handleScannedString)
                    .clipShape(RoundedRectangle(cornerRadius: 20))
                    .overlay(
                        Image("ViewfinderCorners")
                            .resizable()
                            .renderingMode(.template)
                            .foregroundStyle(FerrumTheme.accent)
                            .scaledToFit()
                            .padding(36)
                    )
                    .accessibilityLabel("QR code scanner")

            case .denied:
                cameraDeniedCard
            }
        }
        .aspectRatio(1, contentMode: .fit)
        .overlay(alignment: .bottom) {
            if let scanErrorMessage {
                scanErrorBanner(scanErrorMessage)
                    .padding(12)
            }
        }

        Text("Point the camera at the QR code")
            .font(.footnote)
            .foregroundStyle(FerrumTheme.titleText)
    }

    private func scanErrorBanner(_ message: String) -> some View {
        HStack(alignment: .top, spacing: 8) {
            Text(message)
                .font(.footnote)
                .foregroundStyle(FerrumTheme.warningText)
                .accessibilityLabel("QR scan error: \(message)")
            Spacer(minLength: 0)
            Button {
                scanErrorMessage = nil
                isProcessingScan = false
            } label: {
                Image(systemName: "xmark.circle.fill")
                    .foregroundStyle(FerrumTheme.warningText)
            }
            .accessibilityLabel("Dismiss error")
        }
        .padding(10)
        .background(FerrumTheme.warningBackground, in: RoundedRectangle(cornerRadius: 12))
    }

    private var cameraExplanationCard: some View {
        VStack(spacing: 16) {
            Image(systemName: "camera.fill")
                .font(.largeTitle)
                .foregroundStyle(FerrumTheme.accent)
            Text("Ferrum needs the camera to scan QR codes")
                .font(.headline)
                .foregroundStyle(FerrumTheme.titleText)
                .multilineTextAlignment(.center)
            Text("The camera only reads the code on screen. Frames are processed on this device and never saved or sent anywhere.")
                .font(.footnote)
                .foregroundStyle(FerrumTheme.secondaryText)
                .multilineTextAlignment(.center)
            Button("Allow camera access") {
                Task {
                    cameraAuthorization = await CameraAuthorizationState.requestAccess(
                        tracking: systemPrompts
                    )
                }
            }
            .buttonStyle(FerrumPrimaryButtonStyle())
        }
        .padding(24)
    }

    private var cameraDeniedCard: some View {
        VStack(spacing: 12) {
            Image(systemName: "camera.fill")
                .font(.largeTitle)
                .foregroundStyle(FerrumTheme.secondaryText)
            Text("Camera access is off")
                .font(.headline)
                .foregroundStyle(FerrumTheme.titleText)
            Text("Enable the camera for Ferrum in Settings to scan a QR code, or enter the setup key by hand below.")
                .font(.footnote)
                .foregroundStyle(FerrumTheme.secondaryText)
                .multilineTextAlignment(.center)
        }
        .padding(24)
    }

    private func checkCameraAuthorization() {
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized:
            cameraAuthorization = .authorized
        case .notDetermined:
            // FR-AC-1 / `ios-platform-security`: explain before the system
            // prompt appears, never ask cold.
            cameraAuthorization = .needsExplanation
        case .denied, .restricted:
            cameraAuthorization = .denied
        @unknown default:
            cameraAuthorization = .denied
        }
    }

    private func handleScannedString(_ raw: String) {
        guard !isProcessingScan else { return }
        isProcessingScan = true
        do {
            // FR-AC-1 / invariant I3: the raw scanned string is handed
            // straight to the core; nothing in this shell inspects or
            // parses it first.
            let draft = try Core.entryDraft(fromLink: raw)
            scanErrorMessage = nil
            // The draft carries the scanned secret: it waits where a lock
            // can drop it, and only its token goes into the path.
            path.append(AddAccountRoute.confirm(pendingDrafts.hold(draft)))
        } catch let error as FfiParseError {
            scanErrorMessage = AddAccountErrorMessage.message(for: error)
        } catch {
            // Not one of the parser's own errors: the core broke the
            // call off ("Something went wrong. Try again.") — or, should
            // anything else ever arrive here, this screen's own fixed
            // sentence. Whatever it is, its own description stays off the
            // screen.
            scanErrorMessage = VaultFailureMessage.message(for: error, otherwise: VaultFailureMessage.couldNotReadCode)
                ?? VaultFailureMessage.couldNotReadCode
            isProcessingScan = false
        }
    }
}

private struct AddAccountRow: View {
    /// Either an SF Symbol (for rows with no exported Quar asset, e.g.
    /// "Enter setup key"'s pencil glyph — see the file header) or the name
    /// of an imageset exported from Quar (`s4_import`'s "Download icon"
    /// group, `DownloadIcon`, the same asset `ios-platform-security`'s
    /// `ViewfinderCorners` usage follows).
    let systemImage: String?
    let imageAsset: String?
    let title: String
    let subtitle: String

    init(systemImage: String, title: String, subtitle: String) {
        self.systemImage = systemImage
        self.imageAsset = nil
        self.title = title
        self.subtitle = subtitle
    }

    init(imageAsset: String, title: String, subtitle: String) {
        self.systemImage = nil
        self.imageAsset = imageAsset
        self.title = title
        self.subtitle = subtitle
    }

    var body: some View {
        HStack(spacing: 16) {
            // `s4_manual`/`s4_import`'s own icon container: a small
            // rounded square (`#141b24`) behind the glyph.
            RoundedRectangle(cornerRadius: 10)
                .fill(FerrumTheme.iconBadgeBackground)
                .frame(width: 36, height: 36)
                .overlay(
                    Group {
                        if let imageAsset {
                            Image(imageAsset)
                                .renderingMode(.template)
                                .resizable()
                                .scaledToFit()
                                .frame(width: 16, height: 16)
                        } else if let systemImage {
                            Image(systemName: systemImage)
                                .font(.footnote.weight(.semibold))
                        }
                    }
                    .foregroundStyle(FerrumTheme.accent)
                )
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.body.weight(.semibold))
                    .foregroundStyle(FerrumTheme.titleText)
                Text(subtitle)
                    .font(.footnote)
                    .foregroundStyle(FerrumTheme.secondaryText)
            }
            Spacer()
            // FR-LO-1: `chevron.forward` mirrors under a right-to-left
            // layout direction; `chevron.right` wouldn't.
            Image(systemName: "chevron.forward")
                .foregroundStyle(FerrumTheme.secondaryText)
        }
        .padding(16)
        .background(FerrumTheme.card, in: RoundedRectangle(cornerRadius: 16))
    }
}

/// Shared primary-button look (solid accent-green fill, dark label) used by
/// Onboarding, Add account, and Confirm entry — matches the reference
/// design's "Continue"/"Save account" buttons.
struct FerrumPrimaryButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.body.weight(.semibold))
            .frame(maxWidth: .infinity)
            .padding(.vertical, 14)
            .background(FerrumTheme.accent, in: RoundedRectangle(cornerRadius: 14))
            .foregroundStyle(FerrumTheme.onAccent)
            .opacity(configuration.isPressed ? 0.8 : 1)
    }
}

#Preview {
    NavigationStack {
        AddAccountView(path: .constant(NavigationPath()), systemPrompts: SelfInitiatedPromptTracker())
    }
    .environmentObject(PendingEntryDrafts())
}
