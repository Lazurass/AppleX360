import CryptoKit
import Foundation

/// On-device guest IPA packaging — strategies adapted from
/// Absenti/iBuilder (MIT, see docs/IBUILDER-NOTES.md):
///
/// - Exported-player layout: the guest IPA is a prebuilt player
///   shell (our guest/ template) plus per-game data and a
///   manifest; the shell becomes that game's player because
///   ExportedGame/manifest.json exists. No compiler runs.
/// - Atomic staging: build in a staging folder, verify, then
///   move into place. A failed/cancelled package never touches
///   the previous IPA (iBuilder: "a build that is cancelled or
///   fails leaves the playable game as it was").
/// - Ad-hoc-export stamp: with no signing identity the package
///   is stamped signature=adhoc-export and is export-only; an
///   external signer (SideStore/AltStore/LiveContainer) re-signs
///   at install and MUST keep both entitlements.
/// - Verify before ready: structure is checked (one .app, plist
///   parses, executable present, no _CodeSignature) before the
///   IPA is moved into place; a package that fails verification
///   is never presented as ready.
/// - Seed documents: ExportedGame/documents/ seeds first launch;
///   files already in Documents are never overwritten (guest
///   side honours this when it copies the seed out).
///
/// Honest limits: when the on-device linker produced
/// Documents/GuestCode.dylib (docs/LINK.md Build B) it is injected
/// as Frameworks/GuestCode.dylib with GameData/imports.bin, and
/// the manifest is stamped linked:true — but linked is NOT
/// boot-proven, so playable stays false until a signed guest IPA
/// boots to its first stub/crash-diag line. Without a dylib the
/// package is the previous export-only shell (linked:false). If
/// no guest template is embedded in this build, packaging stops
/// loudly instead of faking an IPA.
enum OnDevicePackage {
    enum Outcome {
        case packaged(fileName: String, bytes: Int64, sha256: String,
                      linked: Bool)
        case noTemplate
        case failed(String)
    }

    private static let entitlements = """
    <?xml version="1.0" encoding="UTF-8"?>
    <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
    <plist version="1.0">
    <dict>
    \t<!-- Load-bearing: 4 GiB guest reservation + jetsam headroom.
    \t     The external signer MUST keep both entitlements. -->
    \t<key>com.apple.developer.kernel.extended-virtual-addressing</key>
    \t<true/>
    \t<key>com.apple.developer.kernel.increased-memory-limit</key>
    \t<true/>
    </dict>
    </plist>
    """

    /// Guest player template: embedded by CI as a bundle resource
    /// (GuestTemplate.app), or dropped in Documents for testing.
    private static func templateURL(docs: URL) -> URL? {
        let fm = FileManager.default
        var candidates: [URL] = []
        if let embedded = Bundle.main.url(
            forResource: "GuestTemplate", withExtension: "app") {
            candidates.append(embedded)
        }
        candidates.append(
            docs.appendingPathComponent("GuestTemplate.app"))
        for candidate in candidates {
            let plist = candidate.appendingPathComponent("Info.plist")
            if fm.fileExists(atPath: plist.path) { return candidate }
        }
        return nil
    }

    private static func sha256(_ url: URL) -> String? {
        guard let handle = try? FileHandle(forReadingFrom: url) else {
            return nil
        }
        defer { try? handle.close() }
        var hasher = SHA256()
        while let chunk = try? handle.read(upToCount: 1024 * 1024),
              !chunk.isEmpty {
            hasher.update(data: chunk)
        }
        return hasher.finalize()
            .map { String(format: "%02x", $0) }.joined()
    }

    /// Package an unsigned guest IPA in Documents. Call OFF the
    /// main thread (copying basefile.pe + zipping).
    static func package(profile: Profiles.Profile,
                        titleID: String,
                        translated: Translator.Result,
                        hle: Hle.Result?) -> Outcome {
        let fm = FileManager.default
        guard let docs = fm.urls(for: .documentDirectory,
                                 in: .userDomainMask).first else {
            return .failed("no Documents directory")
        }
        guard let template = templateURL(docs: docs) else {
            return .noTemplate
        }
        let basefile = docs.appendingPathComponent(
            "extracted/basefile.pe")
        guard fm.fileExists(atPath: basefile.path) else {
            return .failed("basefile.pe missing")
        }

        let appName = profile.title
        let staging = docs.appendingPathComponent(
            ".package-staging-\(titleID)")
        let payload = staging.appendingPathComponent("Payload")
        let app = payload.appendingPathComponent("\(appName).app")
        try? fm.removeItem(at: staging)
        defer { try? fm.removeItem(at: staging) }
        do {
            try fm.createDirectory(at: payload,
                                   withIntermediateDirectories: true)
            try fm.copyItem(at: template, to: app)
            // Unsigned export: strip any signature/provisioning;
            // the install-time signer re-signs everything.
            try? fm.removeItem(at: app.appendingPathComponent(
                "_CodeSignature"))
            try? fm.removeItem(at: app.appendingPathComponent(
                "embedded.mobileprovision"))

            // Stamp identity: own bundle id per title, game name.
            let plistURL = app.appendingPathComponent("Info.plist")
            let plistData = try Data(contentsOf: plistURL)
            guard var info = try PropertyListSerialization
                .propertyList(from: plistData, format: nil)
                as? [String: Any],
                  let executable = info["CFBundleExecutable"]
                    as? String else {
                return .failed("template Info.plist unreadable")
            }
            let bundleID = "com.lazura.applex360.guest."
                + titleID.lowercased()
            info["CFBundleIdentifier"] = bundleID
            info["CFBundleDisplayName"] = appName
            info["CFBundleName"] = appName
            info["AX360ExportedGame"] = true
            let stamped = try PropertyListSerialization.data(
                fromPropertyList: info, format: .binary, options: 0)
            try stamped.write(to: plistURL)

            // Game data + exported-game manifest + seed docs.
            let gameData = app.appendingPathComponent("GameData")
            try fm.createDirectory(at: gameData,
                                   withIntermediateDirectories: true)
            try fm.copyItem(
                at: basefile,
                to: gameData.appendingPathComponent("basefile.pe"))
            // Linked guest code + import table, when the linker
            // produced them this build (stale outputs are cleared
            // before Compile; absence = honest export-only).
            let dylibSource = docs.appendingPathComponent(
                "GuestCode.dylib")
            let importsSource = docs.appendingPathComponent(
                "imports.bin")
            func fileSize(_ url: URL) -> Int64 {
                ((try? fm.attributesOfItem(atPath: url.path))?[.size]
                    as? NSNumber)?.int64Value ?? 0
            }
            let dylibBytes = fileSize(dylibSource)
            let linked = dylibBytes > 0
            let importsBytes = fileSize(importsSource)
            if linked {
                let frameworks = app.appendingPathComponent(
                    "Frameworks")
                try fm.createDirectory(
                    at: frameworks, withIntermediateDirectories: true)
                let dylibDest = frameworks.appendingPathComponent(
                    "GuestCode.dylib")
                try fm.copyItem(at: dylibSource, to: dylibDest)
                // Nested dylib must stay executable in the zip
                // (ZipWriter preserves the exec bit as 0755).
                try fm.setAttributes([.posixPermissions: 0o755],
                                     ofItemAtPath: dylibDest.path)
                guard fileSize(dylibDest) == dylibBytes else {
                    return .failed("staged GuestCode.dylib size "
                                   + "mismatch")
                }
            }
            if importsBytes > 0 {
                try fm.copyItem(
                    at: importsSource,
                    to: gameData.appendingPathComponent("imports.bin"))
            }
            let exported = app.appendingPathComponent("ExportedGame")
            let seed = exported.appendingPathComponent("documents")
            try fm.createDirectory(at: seed,
                                   withIntermediateDirectories: true)
            try """
            First-launch seed. The guest copies these into its
            Documents only when the file is not already there;
            saves/settings are never overwritten by an update.
            """.write(
                to: seed.appendingPathComponent("README.txt"),
                atomically: true, encoding: .utf8)
            let manifest: [String: Any] = [
                "format": 1,
                "title": profile.title,
                "region": profile.region,
                "titleID": titleID,
                "bundleID": bundleID,
                "signature": "adhoc-export",
                "signatureNote": linked
                    ? "adhoc-export: contains linked guest code "
                        + "(Frameworks/GuestCode.dylib); sign "
                        + "externally incl. the nested dylib, keep "
                        + "both entitlements; not boot-proven"
                    : "adhoc-export: no linked guest code; sign "
                        + "externally, keep both entitlements",
                "playable": false,
                "linked": linked,
                "guestCode": linked
                    ? "Frameworks/GuestCode.dylib" : "none",
                "guestCodeBytes": dylibBytes,
                "importsBin": importsBytes > 0,
                "compile": linked
                    ? "linked on-device: Frameworks/"
                        + "GuestCode.dylib (zero undefined symbols) "
                        + "+ GameData/imports.bin; not boot-proven, "
                        + "playable:false until the signed guest "
                        + "boots to its first stub/crash-diag line"
                    : "not linked: no GuestCode.dylib (link "
                        + "skipped/failed or unsupported > 0); "
                        + "export-only shell",
                "functions": translated.functions,
                "instructions": translated.instructions,
                "unimplemented": translated.unimplemented,
                "hleImplemented": hle?.implementedImports ?? 0,
                "hleFunctionImports": hle?.functionImports ?? 0,
                "signerMustKeep": [
                    "com.apple.developer.kernel"
                        + ".extended-virtual-addressing",
                    "com.apple.developer.kernel"
                        + ".increased-memory-limit",
                ],
            ]
            let manifestData = try JSONSerialization.data(
                withJSONObject: manifest,
                options: [.prettyPrinted, .sortedKeys])
            try manifestData.write(
                to: exported.appendingPathComponent("manifest.json"))
            try entitlements.write(
                to: app.appendingPathComponent(
                    "AppleX360.entitlements"),
                atomically: true, encoding: .utf8)

            // Verify before ready (iBuilder verify-ipa gate).
            guard fm.fileExists(atPath: app.appendingPathComponent(
                    executable).path),
                  !fm.fileExists(atPath: app.appendingPathComponent(
                    "_CodeSignature").path) else {
                return .failed("staged app failed verification")
            }

            // Zip Payload/ -> staging IPA, verify the archive,
            // then move into place atomically. Previous IPA is
            // untouched until the new one is proven.
            let stagedIPA = staging.appendingPathComponent(
                "staged.ipa")
            let entries = try ZipWriter.zip(
                directory: staging, rootName: "Payload",
                to: stagedIPA)
            var required = [
                "Payload/\(appName).app/Info.plist",
                "Payload/\(appName).app/\(executable)",
                "Payload/\(appName).app/GameData/basefile.pe",
                "Payload/\(appName).app/ExportedGame/manifest.json",
            ]
            if linked {
                required.append(
                    "Payload/\(appName).app/Frameworks/"
                    + "GuestCode.dylib")
            }
            if importsBytes > 0 {
                required.append(
                    "Payload/\(appName).app/GameData/imports.bin")
            }
            for name in required where !entries.contains(name) {
                let sample = entries.prefix(5)
                    .joined(separator: ", ")
                return .failed(
                    "IPA missing \(name) "
                    + "(\(entries.count) entries: \(sample))")
            }
            let fileName = "\(appName)-unsigned.ipa"
            let destination = docs.appendingPathComponent(fileName)
            let size = ((try? fm.attributesOfItem(
                atPath: stagedIPA.path))?[.size] as? NSNumber)?
                .int64Value ?? 0
            guard size > 0, let digest = sha256(stagedIPA) else {
                return .failed("staged IPA unreadable")
            }
            try? fm.removeItem(at: destination)
            try fm.moveItem(at: stagedIPA, to: destination)
            return .packaged(fileName: fileName, bytes: size,
                             sha256: digest, linked: linked)
        } catch {
            return .failed(error.localizedDescription)
        }
    }
}

/// Minimal streaming ZIP writer (store method, no compression):
/// enough for an unsigned IPA the external signer re-zips anyway.
/// Refuses >4 GiB entries instead of silently truncating (no
/// ZIP64 yet; basefile.pe + shell are far below that).
enum ZipWriter {
    enum ZipError: Error { case tooLarge(String) }

    private static let crcTable: [UInt32] = (0..<256).map { i in
        var crc = UInt32(i)
        for _ in 0..<8 {
            crc = (crc & 1) != 0 ? (crc >> 1) ^ 0xEDB88320 : crc >> 1
        }
        return crc
    }

    private static func crc32(_ data: Data, seed: UInt32) -> UInt32 {
        var crc = seed
        for byte in data {
            crc = crcTable[Int((crc ^ UInt32(byte)) & 0xFF)]
                ^ (crc >> 8)
        }
        return crc
    }

    /// Zip `directory/rootName` recursively. Returns entry names.
    ///
    /// Manual contentsOfDirectory walk, NOT FileManager.enumerator:
    /// the enumerator treats `<Name>.app` as a package and does not
    /// descend into it on iOS, so the first on-device package
    /// produced an IPA with no Payload/<Name>.app/Info.plist (or
    /// anything else from inside the app). Relative names are
    /// carried through the recursion, so /var vs /private/var
    /// symlink prefixes can never corrupt entry names either.
    static func zip(directory: URL, rootName: String,
                    to output: URL) throws -> [String] {
        let fm = FileManager.default
        let root = directory.appendingPathComponent(rootName)
        var files: [(name: String, url: URL, isDir: Bool)] = []
        func collect(_ dir: URL, prefix: String) throws {
            let children = try fm.contentsOfDirectory(
                at: dir,
                includingPropertiesForKeys: [
                    .isRegularFileKey, .isDirectoryKey,
                    .isSymbolicLinkKey,
                ],
                options: [])
                .sorted { $0.lastPathComponent
                    < $1.lastPathComponent }
            for child in children {
                let name = prefix + child.lastPathComponent
                let values = try? child.resourceValues(
                    forKeys: [.isRegularFileKey, .isDirectoryKey,
                              .isSymbolicLinkKey])
                if values?.isSymbolicLink == true {
                    // Store the target's bytes as a regular file;
                    // a dangling link fails loudly on read below.
                    var isDir: ObjCBool = false
                    if fm.fileExists(atPath: child.path,
                                     isDirectory: &isDir),
                       !isDir.boolValue {
                        files.append((name, child, false))
                    }
                } else if values?.isDirectory == true {
                    files.append((name + "/", child, true))
                    try collect(child, prefix: name + "/")
                } else if values?.isRegularFile == true {
                    files.append((name, child, false))
                }
            }
        }
        files.append((rootName + "/", root, true))
        try collect(root, prefix: rootName + "/")
        files.sort { $0.name < $1.name }

        fm.createFile(atPath: output.path, contents: nil)
        let handle = try FileHandle(forWritingTo: output)
        defer { try? handle.close() }
        var offset: UInt64 = 0
        var central = Data()
        func write(_ data: Data) throws {
            try handle.write(contentsOf: data)
            offset += UInt64(data.count)
        }
        func u16(_ value: UInt16) -> Data {
            var v = value.littleEndian
            return Data(bytes: &v, count: 2)
        }
        func u32(_ value: UInt32) -> Data {
            var v = value.littleEndian
            return Data(bytes: &v, count: 4)
        }
        for file in files {
            let attrs = try? fm.attributesOfItem(
                atPath: file.url.path)
            let size: UInt64 = file.isDir ? 0
                : ((attrs?[.size] as? NSNumber)?
                    .uint64Value ?? 0)
            guard size < 0xFFFF_FFFF else {
                throw ZipError.tooLarge(file.name)
            }
            // Preserve the executable bit (guest binary); a flat
            // 0644 IPA can install with a non-executable main binary.
            let perms = (attrs?[.posixPermissions] as? NSNumber)?
                .intValue ?? 0o644
            let mode: UInt32 = file.isDir ? 0o040755
                : (perms & 0o111) != 0 ? 0o100755 : 0o100644
            // CRC pass (streamed), then copy pass.
            var crc: UInt32 = 0
            if !file.isDir {
                crc = 0xFFFF_FFFF
                let reader = try FileHandle(
                    forReadingFrom: file.url)
                while let chunk = try? reader.read(
                    upToCount: 1024 * 1024), !chunk.isEmpty {
                    crc = crc32(chunk, seed: crc)
                }
                try? reader.close()
                crc ^= 0xFFFF_FFFF
            }
            let nameData = Data(file.name.utf8)
            let localOffset = offset
            var header = Data()
            header += u32(0x04034b50)          // local file header
            header += u16(20)                  // version needed
            header += u16(0x0800)              // UTF-8 names
            header += u16(0)                   // store
            header += u16(0) + u16(0x21)       // time/date (1980)
            header += u32(crc)
            header += u32(UInt32(size))
            header += u32(UInt32(size))
            header += u16(UInt16(nameData.count))
            header += u16(0)                   // extra length
            header += nameData
            try write(header)
            if !file.isDir {
                let copier = try FileHandle(
                    forReadingFrom: file.url)
                while let chunk = try? copier.read(
                    upToCount: 1024 * 1024), !chunk.isEmpty {
                    try write(chunk)
                }
                try? copier.close()
            }

            var entry = Data()
            entry += u32(0x02014b50)           // central directory
            entry += u16(0x0314)               // made by Unix, v20
            entry += u16(20)
            entry += u16(0x0800)
            entry += u16(0)
            entry += u16(0) + u16(0x21)
            entry += u32(crc)
            entry += u32(UInt32(size))
            entry += u32(UInt32(size))
            entry += u16(UInt16(nameData.count))
            entry += u16(0) + u16(0) + u16(0)  // extra/comment/disk
            entry += u16(0)                    // internal attrs
            entry += u32(mode << 16)           // external attrs
            entry += u32(UInt32(localOffset))
            entry += nameData
            central += entry
        }
        let centralOffset = offset
        try write(central)
        var end = Data()
        end += u32(0x06054b50)                 // end of central dir
        end += u16(0) + u16(0)
        end += u16(UInt16(files.count))
        end += u16(UInt16(files.count))
        end += u32(UInt32(central.count))
        end += u32(UInt32(centralOffset))
        end += u16(0)
        try write(end)
        return files.map { $0.name }
    }
}
