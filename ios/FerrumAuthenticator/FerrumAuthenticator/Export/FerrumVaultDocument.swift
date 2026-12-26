//
//  FerrumVaultDocument.swift
//  FerrumAuthenticator
//
//  Sprint S5, FR-EX-1: the `FileDocument` wrapper `ExportView.fileExporter`
//  hands to SwiftUI's own file-saving UI. `.fileExporter` writes directly
//  to wherever the user picks when they tap Save — this shell creates no
//  intermediate temp file (the system may; `TemporaryFiles` removes it),
//  and nothing is written anywhere *except* that explicit, user-
//  driven save (invariant I2: export is one of the only two legitimate
//  exits for a seed, and this is that exit, not a side channel). The bytes
//  themselves are already the encrypted `.ferrumvault` payload
//  `VaultHandle.exportToPassphrase` produced — this type never sees
//  plaintext.
//

import SwiftUI
import UniformTypeIdentifiers

struct FerrumVaultDocument: FileDocument {
    // `.data` (generic "public.data") rather than a declared custom UTI:
    // registering a real exported UTI for `.ferrumvault` needs a
    // `UTExportedTypeDeclarations` entry in Info.plist, which this
    // project's build-setting-generated Info.plist
    // (`GENERATE_INFOPLIST_FILE = YES`) has no simple key for — a real
    // Info.plist file would be a bigger structural change than this
    // sprint's job. `defaultFilename` below still carries the
    // `.ferrumvault` extension explicitly, so the save sheet suggests the
    // right name even though the declared content type is generic.
    static var readableContentTypes: [UTType] { [.data] }
    static var writableContentTypes: [UTType] { [.data] }

    var data: Data

    init(data: Data) {
        self.data = data
    }

    init(configuration: ReadConfiguration) throws {
        data = configuration.file.regularFileContents ?? Data()
    }

    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: data)
    }
}
