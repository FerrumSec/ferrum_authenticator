//
//  FerrumVaultImportView.swift
//  FerrumAuthenticator
//
//  Sprint S5, FR-IM-1: pick a `.ferrumvault` file, enter its passphrase,
//  merge it into this vault. Not a separate artboard in the Quar file (the
//  live `s7` scene graph is the source picker only) — styled with a plain
//  `Form`, the same precedent `ManualEntryView` set for Add account's own
//  secondary, undesigned screens, rather than inventing card styling that
//  belongs to a designer, not this sprint.
//
//  A wrong passphrase (`FfiVaultError.WrongPassphrase`, via
//  `VaultFileErrorMessage`) is worded specifically so the user doesn't
//  read it as corruption — the vault underneath is untouched, matching
//  `VaultHandle.importFerrumvault`'s own doc comment that a failed import
//  never mutates state at all.
//
//  2026-12-11: the passphrase is held in a `SecretText` — cleared once the
//  import has succeeded, when this screen goes away, and (through
//  `VaultSession.lock()`) the moment the vault locks. A `String`: cleared
//  means dropped, not overwritten. A wrong passphrase leaves it in the
//  field to be corrected.
//

import SwiftUI
import UniformTypeIdentifiers

struct FerrumVaultImportView: View {
    @Binding var path: NavigationPath
    @EnvironmentObject private var session: VaultSession

    let onImported: (FfiMergeReport) -> Void

    @State private var pickedFileURL: URL?
    @State private var showFileImporter = false
    @StateObject private var passphrase = SecretText()
    @State private var errorMessage: String?
    @State private var isImporting = false

    /// Now resolves to the real `com.ferrumsec.authenticator.ferrumvault`
    /// type declared in `Info.plist`'s `UTExportedTypeDeclarations` —
    /// `UTType(filenameExtension:)` used to return `nil` for this
    /// never-registered extension and fall back to `.data` (the broadest
    /// possible catch-all), so the picker below was never actually scoped
    /// to `.ferrumvault` files the way its name implied. The `?? .data`
    /// here only guards against the lookup somehow failing again (e.g. a
    /// future Info.plist regression); it is not meant to widen the
    /// picker's actual allowed types below on purpose.
    private var ferrumVaultContentType: UTType {
        UTType(filenameExtension: "ferrumvault") ?? .data
    }

    var body: some View {
        Form {
            Section("File") {
                Button {
                    showFileImporter = true
                } label: {
                    HStack {
                        Text(pickedFileURL?.lastPathComponent ?? "Choose .ferrumvault file")
                            .foregroundStyle(pickedFileURL == nil ? FerrumTheme.accent : FerrumTheme.titleText)
                        Spacer()
                        if pickedFileURL != nil {
                            Image(systemName: "checkmark.circle.fill")
                                .foregroundStyle(FerrumTheme.accent)
                        }
                    }
                }
            }

            if pickedFileURL != nil {
                Section("Passphrase") {
                    SecureField("The passphrase this file was exported with", text: $passphrase.text)
                        .textContentType(.password)
                        .accessibilityLabel("Passphrase")
                }

                if let errorMessage {
                    Section {
                        Text(errorMessage)
                            .foregroundStyle(FerrumTheme.warningText)
                            .accessibilityLabel("Import error: \(errorMessage)")
                    }
                    .listRowBackground(FerrumTheme.warningBackground)
                }

                Section {
                    Button {
                        importTapped()
                    } label: {
                        if isImporting {
                            ProgressView().tint(FerrumTheme.onAccent)
                        } else {
                            Text("Import")
                        }
                    }
                    .buttonStyle(FerrumPrimaryButtonStyle())
                    .disabled(passphrase.text.isEmpty || isImporting)
                    .listRowInsets(EdgeInsets())
                    .listRowBackground(Color.clear)
                }
            }
        }
        .navigationTitle("Ferrum vault file")
        .navigationBarTitleDisplayMode(.inline)
        .onDisappear { passphrase.wipe() }
        .fileImporter(
            isPresented: $showFileImporter,
            // Scoped to just `.ferrumvault` now that it's a real declared
            // UTI (see `ferrumVaultContentType`'s own doc comment) — no
            // `.data` alongside it; unlike `ThirdPartyImportView`'s
            // deliberately broad `.item` (FR-IM-5's "wrong file for this
            // row" case), a `.ferrumvault` file always has this extension
            // since Ferrum itself names it at export time, so there's no
            // equivalent reason to keep this one maximally permissive.
            allowedContentTypes: [ferrumVaultContentType],
            allowsMultipleSelection: false,
            onCompletion: handleFilePicked
        )
    }

    private func handleFilePicked(_ result: Result<[URL], Error>) {
        switch result {
        case .success(let urls):
            pickedFileURL = urls.first
            errorMessage = nil
        case .failure(let error):
            errorMessage = "Couldn't open that file (\(error.localizedDescription))."
        }
    }

    private func importTapped() {
        guard let pickedFileURL else { return }
        isImporting = true
        errorMessage = nil

        let didStartAccessing = pickedFileURL.startAccessingSecurityScopedResource()
        defer {
            if didStartAccessing { pickedFileURL.stopAccessingSecurityScopedResource() }
        }

        do {
            // I3: this shell only reads raw bytes off disk here — parsing
            // and decrypting the `.ferrumvault` payload happens entirely
            // inside `importFerrumvault`, in Rust. The read refuses a file
            // over the import limit before loading it (`ImportSizeLimit`).
            let data = try ImportSizeLimit.read(contentsOf: pickedFileURL)
            let report = try session.importFerrumvault(bytes: data, passphrase: passphrase.text)
            isImporting = false
            // Its one use is over.
            passphrase.wipe()
            onImported(report)
            // Pop exactly one level — back to Import's own root list, not
            // past it (see `ImportView`'s header comment: this path is now
            // shared with whichever ancestor stack pushed Import itself).
            path.removeLast()
        } catch let error as FfiVaultError {
            isImporting = false
            errorMessage = VaultFileErrorMessage.message(for: error)
        } catch is ImportSizeLimit.TooLarge {
            isImporting = false
            errorMessage = ImportSizeLimit.tooLargeMessage
        } catch {
            isImporting = false
            errorMessage = "Couldn't read that file (\(error.localizedDescription))."
        }
    }
}

#Preview {
    NavigationStack {
        FerrumVaultImportView(path: .constant(NavigationPath()), onImported: { _ in })
            .environmentObject(VaultSession())
    }
}
