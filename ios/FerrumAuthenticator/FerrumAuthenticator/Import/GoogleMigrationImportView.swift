//
//  GoogleMigrationImportView.swift
//  FerrumAuthenticator
//
//  Sprint S5, FR-IM-2: scans Google Authenticator's own export QR codes.
//  Google's export UI splits a large account list across several QR
//  codes shown one at a time; each is independently decodable
//  (`otpauth-migration://offline?data=...`), so this screen calls
//  `VaultSession.importGoogleMigration` once per *distinct* scanned code
//  and accumulates the running `FfiMergeReport`/`unsupported` totals,
//  showing "n of m" from `batchSize`/`batchIndex` when Google's export
//  provided them (a single-code export has neither, so the progress line
//  is omitted rather than showing a nonsensical "1 of nil").
//
//  Repeat suppression is keyed on the *raw scanned string itself*,
//  checked *before* calling into the core — not on `batchIndex`, which is
//  only known after the call returns, and which a single-code
//  (non-batched) export never has at all. Since 2026-12-11 what is kept
//  for that is a hash of each string (`processedCodeHashes`), not the
//  string: a migration code *is* the accounts' secrets, and every one
//  scanned used to stay in memory for as long as this screen was open.
//  The hash is Swift's own `Hashable` value — per-process, not reversible,
//  and all a "seen this one already" check needs. Camera frames of
//  the same physical QR code arrive many times a second for as long as
//  it's in view; without this, the same code would be re-imported on
//  every frame (the core's own duplicate-detection merge rule would catch
//  the resulting entries and report them as `skipped` rather than
//  double-adding them, but `totals.skipped` would then climb without
//  bound while the user simply holds the phone still, which is its own
//  bug worth avoiding rather than relying on the merge rule to mask it).
//
//  Reuses `QRScannerView` (`AVCaptureMetadataOutput`, on-device, FR-AC-1's
//  own scanner) and `CameraAuthorizationState` as-is from Add account —
//  no second scanning implementation, per `ios-platform-security`/I1/I6.
//

import AVFoundation
import SwiftUI

struct GoogleMigrationImportView: View {
    @Binding var path: NavigationPath
    @EnvironmentObject private var session: VaultSession

    let onFinished: (ImportOutcome) -> Void

    @State private var cameraAuthorization: CameraAuthorizationState = .checking
    @State private var isProcessingScan = false
    @State private var errorMessage: String?

    @State private var totals = FfiMergeReport(added: 0, updated: 0, skipped: 0)
    @State private var unsupportedTotal: UInt32 = 0
    @State private var scannedBatchIndexes: Set<UInt32> = []
    @State private var processedCodeHashes: Set<Int> = []
    @State private var batchSize: UInt32?
    @State private var scannedAnyCode = false

    var body: some View {
        VStack(spacing: 16) {
            scannerCard

            if scannedAnyCode {
                progressSummary
            } else {
                Text("Scan a QR code from Google Authenticator's \u{201c}Export accounts\u{201d} screen.")
                    .font(.footnote)
                    .foregroundStyle(FerrumTheme.secondaryText)
                    .multilineTextAlignment(.center)
            }

            if let errorMessage {
                Text(errorMessage)
                    .font(.footnote)
                    .foregroundStyle(FerrumTheme.warningText)
                    .padding(10)
                    .frame(maxWidth: .infinity)
                    .background(FerrumTheme.warningBackground, in: RoundedRectangle(cornerRadius: 12))
                    .accessibilityLabel("Scan error: \(errorMessage)")
            }

            Button("Done") {
                finish()
            }
            .buttonStyle(scannedAnyCode ? AnyButtonStyle(FerrumPrimaryButtonStyle()) : AnyButtonStyle(FerrumSecondaryButtonStyle()))
        }
        .padding()
        .background(FerrumTheme.background.ignoresSafeArea())
        .navigationTitle("Google Authenticator")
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
            Button("Allow camera access") {
                Task {
                    cameraAuthorization = await CameraAuthorizationState.requestAccess(
                        tracking: session.systemPrompts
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
            Text("Enable the camera for Ferrum in Settings to scan Google Authenticator's export codes.")
                .font(.footnote)
                .foregroundStyle(FerrumTheme.secondaryText)
                .multilineTextAlignment(.center)
        }
        .padding(24)
    }

    private var progressSummary: some View {
        VStack(spacing: 6) {
            if let progress = ImportSummaryText.scanProgress(scannedCount: scannedBatchIndexes.count, batchSize: batchSize) {
                Text(progress)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(FerrumTheme.titleText)
            }
            Text(ImportSummaryText.countsLine(totals))
                .font(.footnote)
                .foregroundStyle(FerrumTheme.secondaryText)
            if let unsupportedCallout = ImportSummaryText.unsupportedCallout(count: unsupportedTotal) {
                Text(unsupportedCallout)
                    .font(.footnote)
                    .foregroundStyle(FerrumTheme.warningText)
                    .multilineTextAlignment(.center)
            }
        }
        .accessibilityElement(children: .combine)
    }

    private func checkCameraAuthorization() {
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized:
            cameraAuthorization = .authorized
        case .notDetermined:
            cameraAuthorization = .needsExplanation
        case .denied, .restricted:
            cameraAuthorization = .denied
        @unknown default:
            cameraAuthorization = .denied
        }
    }

    private func handleScannedString(_ raw: String) {
        guard !isProcessingScan else { return }
        // The same physical QR code fires this callback on every frame it's
        // in view — check the raw string itself *before* calling into the
        // core, so a code the user is still holding in frame is never
        // re-imported (see file header).
        let codeHash = raw.hashValue
        guard !processedCodeHashes.contains(codeHash) else { return }

        isProcessingScan = true
        defer { isProcessingScan = false }
        processedCodeHashes.insert(codeHash)

        do {
            // I3: the raw scanned string goes straight to the core; this
            // view never inspects or decodes the migration payload itself.
            let result = try session.importGoogleMigration(migrationUri: raw)

            if let index = result.batchIndex {
                scannedBatchIndexes.insert(index)
            } else {
                // No batch info at all (a single-code export): count it
                // as the one-and-only "code" scanned so the summary still
                // reads sensibly.
                scannedBatchIndexes.insert(0)
            }
            batchSize = result.batchSize

            totals = FfiMergeReport(
                added: totals.added + result.report.added,
                updated: totals.updated + result.report.updated,
                skipped: totals.skipped + result.report.skipped
            )
            unsupportedTotal += result.unsupported
            scannedAnyCode = true
            errorMessage = nil
        } catch {
            // One fixed sentence per kind of failure, and none at all if
            // the vault locked under the scan (`ImportFailureMessage`).
            errorMessage = ImportFailureMessage.message(
                for: error, otherwise: ImportFailureMessage.couldNotReadScannedCode
            )
        }
    }

    private func finish() {
        if scannedAnyCode {
            onFinished(
                ImportOutcome(
                    sourceTitle: "Google Authenticator",
                    report: totals,
                    unsupportedCount: unsupportedTotal
                )
            )
        }
        // Pop exactly one level — back to Import's own root list, not past
        // it (see `ImportView`'s header comment: this path is now shared
        // with whichever ancestor stack pushed Import itself).
        path.removeLast()
    }
}

/// Lets the "Done" button switch between the primary and secondary button
/// looks depending on whether anything was actually scanned yet, without
/// duplicating either style's `ButtonStyle` body.
private struct AnyButtonStyle: ButtonStyle {
    private let _makeBody: (Configuration) -> AnyView
    init<S: ButtonStyle>(_ style: S) {
        _makeBody = { configuration in AnyView(style.makeBody(configuration: configuration)) }
    }
    func makeBody(configuration: Configuration) -> some View { _makeBody(configuration) }
}

#Preview {
    NavigationStack {
        GoogleMigrationImportView(path: .constant(NavigationPath()), onFinished: { _ in })
            .environmentObject(VaultSession())
    }
}
