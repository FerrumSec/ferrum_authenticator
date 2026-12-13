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
//  for that is a hash of each string (`MigrationScanLedger`), not the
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
//  2026-12-12 (the import that asks): a scanned code can answer with
//  questions instead of a report (`ImportChoices.swift`). The choices
//  screen is then pushed over this one — which stops the camera — and no
//  other code is taken until it has ended: starting the next import would
//  end the one that is waiting. What it ends in decides what becomes of
//  the code: imported, and counted like any other; or not imported — the
//  user went back, or the import failed — in which case it is not counted
//  and may be scanned again once it has been out of the camera's view
//  (`MigrationScanLedger`, which is also where the hashes above now live).
//  The same goes for a code whose import fails outright, before any
//  choices: it used to stay marked as dealt with, so that "try scanning it
//  again" could not be done without leaving the screen. All of this is
//  `MigrationScan`'s to decide; this view only reports what happened.
//  The callout for accounts that were left out no longer says they "use an
//  unsupported algorithm": the core's count is of every account left out,
//  for any reason (`ImportSummaryText.unsupportedCallout`). Nor does it say
//  "in this code": what is shown here is the total over every code of the
//  batch scanned so far.
//
//  Reuses `QRScannerView` (`AVCaptureMetadataOutput`, on-device, FR-AC-1's
//  own scanner) and `CameraAuthorizationState` as-is from Add account —
//  no second scanning implementation, per `ios-platform-security`/I1/I6.
//

import AVFoundation
import SwiftUI

struct GoogleMigrationImportView: View {
    @Binding var path: NavigationPath
    @ObservedObject var waitingImports: WaitingImports
    @EnvironmentObject private var session: VaultSession

    let onFinished: (ImportOutcome) -> Void

    @State private var cameraAuthorization: CameraAuthorizationState = .checking
    @State private var errorMessage: String?

    /// Which codes have been dealt with (hashes, never the codes), whether
    /// one is being imported or is waiting for the user's choices, and
    /// what the codes imported so far add up to. Everything this screen
    /// decides about a scanned code is decided in there.
    @StateObject private var desk = ImportDesk(MigrationScan())
    /// The scan as it is now. Changed only through `desk.update`, which
    /// keeps `ImportActivity` told in the same step.
    private var scan: MigrationScan { desk.state }

    private var progress: MigrationImportProgress { scan.progress }
    private var scannedAnyCode: Bool { progress.scannedAnyCode }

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
            // Not while a code is being imported or is waiting for the
            // user's choices. (What decides is `finish()` asking again:
            // this is how the button was last drawn.)
            .disabled(!scan.mayFinish)
        }
        .padding()
        .background(FerrumTheme.background.ignoresSafeArea())
        .navigationTitle("Google Authenticator")
        // Whatever this screen's import is left as, it is settled from here
        // too (`settlingImports`).
        .settlingImports(waitingImports, in: $path)
        // And a link from another app waits for what this screen is in the
        // middle of (`ImportDesk`).
        .attended(by: desk)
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
            if let scanned = ImportSummaryText.scanProgress(
                scannedCount: progress.scannedBatchIndexes.count, batchSize: progress.batchSize
            ) {
                Text(scanned)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(FerrumTheme.titleText)
            }
            Text(ImportSummaryText.countsLine(progress.totals))
                .font(.footnote)
                .foregroundStyle(FerrumTheme.secondaryText)
            if let unsupportedCallout = ImportSummaryText.unsupportedCallout(count: progress.unsupportedTotal) {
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
        // The same physical QR code fires this callback on every frame it's
        // in view. Whether this one is to be imported — it has not been
        // dealt with, no other code is being imported, and none is waiting
        // for the user's choices (the next import would end it) — is asked
        // *before* calling into the core (see file header).
        let code = raw.hashValue
        guard desk.update({ $0.begin(code, at: Date()) }) else { return }

        do {
            // I3: the raw scanned string goes straight to the core; this
            // view never inspects or decodes the migration payload itself.
            let result = try session.importGoogleMigration(migrationUri: raw)
            errorMessage = nil
            let found = MigrationScan.Findings(
                unsupported: result.unsupported, batchIndex: result.batchIndex, batchSize: result.batchSize
            )

            switch result.outcome {
            case .imported(let report):
                desk.update { $0.imported(found, report: report) }
            case .needsChoices(let importId, let conflicts, let rest):
                // Nothing has been imported. The code is counted only if
                // the choices end in an import; otherwise it is put aside,
                // to be scanned again.
                desk.update { $0.asked(code, found) }
                let desk = self.desk
                let errorMessage = $errorMessage
                waitingImports.ask(
                    importId: importId, conflicts: conflicts, rest: rest, in: session, path: $path
                ) { end in
                    if let message = desk.update({ $0.choicesEnded(end, at: Date()) }) {
                        errorMessage.wrappedValue = message
                    }
                }
            }
        } catch {
            // No report, so not dealt with: "try scanning it again" has to
            // be something that can be done. Not imported — unless the
            // core broke the call off after its save had gone through, and
            // then a second scan skips what the vault already has
            // (`MigrationScan.failed`).
            desk.update { $0.failed(code, at: Date(), with: error) }
            // One fixed sentence per kind of failure, and none at all if
            // the vault locked under the scan (`ImportFailureMessage`).
            errorMessage = ImportFailureMessage.message(
                for: error, otherwise: ImportFailureMessage.couldNotReadScannedCode
            )
        }
    }

    private func finish() {
        // This is the one import screen on which an import starts by
        // itself — from the camera — and not from a tap. A "Done" tapped a
        // moment before a code in view turns out to ask arrives after the
        // choices screen has been pushed and before it is drawn. It used
        // to take "the last element" off the path — the choices screen's
        // route — and to report totals without that code, leaving the
        // import waiting in the core with no screen (found in review,
        // 2026-12-13). So: not while a code is being imported or is
        // waiting for the user's choices…
        guard scan.mayFinish else { return }
        if scannedAnyCode {
            onFinished(
                ImportOutcome(
                    sourceTitle: "Google Authenticator",
                    report: progress.totals,
                    unsupportedCount: progress.unsupportedTotal
                )
            )
        }
        // …and back to Import's own root list by taking this screen's own
        // route off the path — nothing at all if it is not the last thing
        // in it (`NavigationPath.leave`).
        path.leave(.googleMigration)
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
        GoogleMigrationImportView(path: .constant(NavigationPath()), waitingImports: WaitingImports(), onFinished: { _ in })
            .environmentObject(VaultSession())
    }
}
