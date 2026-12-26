//
//  QRScannerView.swift
//  FerrumAuthenticator
//
//  Sprint S3, FR-AC-1: live camera QR scanning using `AVCaptureMetadataOutput`
//  with `metadataObjectTypes = [.qr]` — the system's own on-device detector,
//  per `ios-platform-security` — never a third-party or cloud-backed
//  scanning library (I1/I6). The decoded string is handed straight to the
//  caller; this file never inspects, validates, or parses it (invariant
//  I3) — that's `parseOtpauth`'s job, called from `AddAccountView`, not here.
//

@preconcurrency import AVFoundation
import SwiftUI

/// Thin `UIViewControllerRepresentable` wrapper around an `AVCaptureSession`
/// configured for QR-only metadata detection. Reports every decoded string
/// via `onCode` — including repeats, since the same QR code sitting in
/// frame fires the delegate repeatedly; `AddAccountView` is responsible for
/// not re-processing a code while it's already showing a result for one.
struct QRScannerView: UIViewControllerRepresentable {
    var onCode: (String) -> Void

    func makeUIViewController(context: Context) -> ScannerViewController {
        let controller = ScannerViewController()
        controller.onCode = onCode
        return controller
    }

    func updateUIViewController(_ uiViewController: ScannerViewController, context: Context) {
        uiViewController.onCode = onCode
    }

    // `@preconcurrency`: `AVCaptureMetadataOutputObjectsDelegate` is a plain
    // (non-isolated) Objective-C protocol, while `UIViewController` — and
    // so this subclass — is implicitly main-actor isolated under Swift 6.
    // The delegate callback is guaranteed to land on the main thread
    // regardless (`setMetadataObjectsDelegate(self, queue: .main)` below),
    // so this downgrades the compiler's conservative cross-actor-conformance
    // check rather than papering over an actual data race.
    final class ScannerViewController: UIViewController, @preconcurrency AVCaptureMetadataOutputObjectsDelegate {
        var onCode: ((String) -> Void)?

        // Both are touched on `sessionQueue` only (the preview layer, made
        // on the main thread, is merely handed the session): the queue is
        // what keeps them safe, and the compiler cannot see that.
        private nonisolated(unsafe) let session = AVCaptureSession()
        private var previewLayer: AVCaptureVideoPreviewLayer?
        private nonisolated(unsafe) var isConfigured = false

        // A real, confirmed bug this session's live testing turned up: the
        // previous code dispatched `startRunning()` asynchronously (in
        // `viewWillAppear`) but called `stopRunning()` *synchronously on
        // the main thread* (in `viewWillDisappear`). Navigating away
        // quickly -- e.g. Add account's scanner, straight to "Import from
        // another app" -- could run `stopRunning()` before the queued
        // `startRunning()` had even begun, racing the two against each
        // other. That corrupted the capture pipeline's Core Animation
        // layer tree badly enough to show as a process-wide "invalid
        // layer" warning-triangle placeholder that persisted across every
        // screen afterward (Import *and*, going back, Add account too) --
        // not a per-screen glitch, a one-time pipeline corruption. Apple's
        // own AVCam sample's fix is the fix here too: every session
        // lifecycle call -- configure, start, stop -- serialized onto one
        // dedicated queue, never racing the main thread or each other.
        private let sessionQueue = DispatchQueue(label: "com.ferrumsec.authenticator.qrscanner.session")

        override func viewDidLoad() {
            super.viewDidLoad()
            view.backgroundColor = .black
            sessionQueue.async { [weak self] in
                self?.configureSessionIfNeeded()
            }
        }

        override func viewDidLayoutSubviews() {
            super.viewDidLayoutSubviews()
            previewLayer?.frame = view.bounds
        }

        override func viewWillAppear(_ animated: Bool) {
            super.viewWillAppear(animated)
            sessionQueue.async { [session] in
                if !session.isRunning {
                    session.startRunning()
                }
            }
        }

        override func viewWillDisappear(_ animated: Bool) {
            super.viewWillDisappear(animated)
            sessionQueue.async { [session] in
                if session.isRunning {
                    session.stopRunning()
                }
            }
        }

        private nonisolated func configureSessionIfNeeded() {
            guard !isConfigured else { return }
            guard let device = AVCaptureDevice.default(for: .video),
                  let input = try? AVCaptureDeviceInput(device: device),
                  session.canAddInput(input)
            else { return }

            session.addInput(input)

            let metadataOutput = AVCaptureMetadataOutput()
            guard session.canAddOutput(metadataOutput) else { return }
            session.addOutput(metadataOutput)

            metadataOutput.setMetadataObjectsDelegate(self, queue: .main)
            // QR only — this screen never needs barcodes or any other
            // symbology, and limiting the type list avoids spurious
            // detections of unrelated codes.
            metadataOutput.metadataObjectTypes = [.qr]
            isConfigured = true

            // `AVCaptureVideoPreviewLayer` creation/insertion touches
            // `view.layer`/`view.bounds` — UIKit, so back on the main
            // thread, same as the rest of this file always did; only the
            // session's own start/stop/configure calls move to
            // `sessionQueue`.
            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                let layer = AVCaptureVideoPreviewLayer(session: self.session)
                layer.videoGravity = .resizeAspectFill
                layer.frame = self.view.bounds
                self.view.layer.addSublayer(layer)
                self.previewLayer = layer
            }
        }

        func metadataOutput(
            _ output: AVCaptureMetadataOutput,
            didOutput metadataObjects: [AVMetadataObject],
            from connection: AVCaptureConnection
        ) {
            for object in metadataObjects {
                guard let readable = object as? AVMetadataMachineReadableCodeObject,
                      readable.type == .qr,
                      let value = readable.stringValue
                else { continue }
                onCode?(value)
            }
        }
    }
}
