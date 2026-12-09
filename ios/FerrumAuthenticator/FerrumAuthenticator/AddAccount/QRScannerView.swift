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

        private let session = AVCaptureSession()
        private var previewLayer: AVCaptureVideoPreviewLayer?

        override func viewDidLoad() {
            super.viewDidLoad()
            view.backgroundColor = .black
            configureSession()
        }

        override func viewDidLayoutSubviews() {
            super.viewDidLayoutSubviews()
            previewLayer?.frame = view.bounds
        }

        override func viewWillAppear(_ animated: Bool) {
            super.viewWillAppear(animated)
            if !session.isRunning {
                DispatchQueue.global(qos: .userInitiated).async { [session] in
                    session.startRunning()
                }
            }
        }

        override func viewWillDisappear(_ animated: Bool) {
            super.viewWillDisappear(animated)
            if session.isRunning {
                session.stopRunning()
            }
        }

        private func configureSession() {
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

            let layer = AVCaptureVideoPreviewLayer(session: session)
            layer.videoGravity = .resizeAspectFill
            layer.frame = view.bounds
            view.layer.addSublayer(layer)
            previewLayer = layer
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
