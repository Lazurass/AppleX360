import CryptoKit
import Foundation

/// Compile-export bundle: everything Mac/CI needs to compile the
/// lifted C and package the guest IPA, in one folder in Documents
/// (Files → AppleX360 → <Title>-<Region>-compile-export).
///
/// iOS has no clang, so BUILD cannot finish on-device. This bundle
/// is the honest hand-off: lifted chunks + runtime.c + hle.c +
/// basefile.pe + manifests + entitlements + exact commands.
/// Files are hardlinked when possible (APFS, same volume) so a
/// ~407 MB Deadpool export does not double storage; copying the
/// folder out of Files copies real bytes. SHA-256 per file is
/// recorded in export-manifest.json so a partial copy is caught
/// by tools/package_guest_ipa.sh before it wastes a CI run.
///
/// Lifted C / basefile.pe / default.xex are the user's game code:
/// never commit an export bundle or a packaged guest IPA.
enum ExportBundle {
    struct Result {
        let folderName: String
        let files: Int
        let bytes: Int64
        let manifestBytes: Int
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

    private static func slug(_ text: String) -> String {
        let mapped = text.map { $0.isLetter || $0.isNumber ? $0 : "-" }
        let joined = String(mapped)
        return joined.isEmpty ? "Guest" : joined
    }

    private static func sha256(_ url: URL) -> String? {
        guard let handle = try? FileHandle(forReadingFrom: url) else {
            return nil
        }
        defer { try? handle.close() }
        var hasher = SHA256()
        // Per-chunk pool: generate() hashes ~400 MB across all
        // sources through here, so each chunk's autoreleased
        // read temporaries must drain per MiB (jetsam). Read
        // error / EOF / empty chunk still ends the loop and
        // returns the hash of what was read, exactly as before.
        while true {
            let step = autoreleasepool {
                () -> (count: Int, hasher: SHA256) in
                guard let chunk = try? handle.read(
                    upToCount: 1024 * 1024), !chunk.isEmpty else {
                    return (0, hasher)
                }
                var updatedHasher = hasher
                updatedHasher.update(data: chunk)
                return (chunk.count, updatedHasher)
            }
            if step.count == 0 { break }
            hasher = step.hasher
        }
        return hasher.finalize()
            .map { String(format: "%02x", $0) }.joined()
    }

    /// Build the bundle. Call OFF the main thread (hashing ~400 MB
    /// of lifted C). Returns nil on any missing source / write
    /// failure — a partial bundle is never presented as ready.
    static func generate(profile: Profiles.Profile,
                         titleID: String,
                         translated: Translator.Result,
                         hle: Hle.Result?) -> Result? {
        let fm = FileManager.default
        guard let docs = fm.urls(for: .documentDirectory,
                                 in: .userDomainMask).first else {
            return nil
        }
        let folderName = "\(slug(profile.title))-\(slug(profile.region))"
            + "-compile-export"
        let folder = docs.appendingPathComponent(folderName)

        var sources: [(name: String, url: URL)] = [
            ("lifted.h", docs.appendingPathComponent("lifted.h")),
            ("runtime.c", docs.appendingPathComponent("runtime.c")),
            ("compile-manifest.json",
             docs.appendingPathComponent("compile-manifest.json")),
            ("basefile.pe",
             docs.appendingPathComponent("extracted/basefile.pe")),
            ("default.xex", XexInfo.extractedXexURL()),
        ]
        if hle != nil {
            sources.append(("hle.c", docs.appendingPathComponent("hle.c")))
        }
        // Direct ARM64 backend output + on-device linked guest
        // code ride along when present; absence never blocks the
        // export. GuestCode.dylib is the user's game code, same
        // never-commit rule as the lifted C.
        for name in ["arm64.o", "arm64-manifest.json",
                     "GuestCode.dylib", "imports.bin"] {
            let url = docs.appendingPathComponent(name)
            if fm.fileExists(atPath: url.path) {
                sources.append((name, url))
            }
        }
        for index in 0..<translated.chunks {
            let name = "lifted-\(index).c"
            sources.append((name, docs.appendingPathComponent(name)))
        }
        for source in sources
        where !fm.fileExists(atPath: source.url.path) {
            return nil
        }

        try? fm.removeItem(at: folder)
        guard (try? fm.createDirectory(
            at: folder, withIntermediateDirectories: true)) != nil else {
            return nil
        }

        var entries: [[String: Any]] = []
        var totalBytes: Int64 = 0
        for source in sources {
            let dest = folder.appendingPathComponent(source.name)
            // Hardlink first (no extra storage); copy fallback.
            if (try? fm.linkItem(at: source.url, to: dest)) == nil {
                guard (try? fm.copyItem(at: source.url, to: dest)) != nil
                else { return nil }
            }
            let size = ((try? fm.attributesOfItem(atPath: dest.path))?[
                .size] as? NSNumber)?.int64Value ?? 0
            guard size > 0, let digest = sha256(dest) else { return nil }
            totalBytes += size
            entries.append(["file": source.name, "bytes": size,
                            "sha256": digest])
        }

        let bundleID = "com.lazura.applex360.guest."
            + titleID.lowercased()
        let linked = sources.contains { $0.name == "GuestCode.dylib" }
        let manifest: [String: Any] = [
            "format": 1,
            "status": linked
                ? "linked on-device (GuestCode.dylib, zero "
                    + "undefined symbols), not boot-proven, not "
                    + "playable; Mac/CI route in BUILD-README.md "
                    + "still applies to the lifted C"
                : "not compiled, not packaged: no clang on iOS; "
                    + "run the commands in BUILD-README.md on Mac/CI",
            "playable": false,
            "linked": linked,
            "title": profile.title,
            "region": profile.region,
            "titleID": titleID,
            "xexSHA256": profile.xexSHA256,
            "furthestStage": profile.furthestStage,
            "functions": translated.functions,
            "instructions": translated.instructions,
            "unimplemented": translated.unimplemented,
            "chunks": translated.chunks,
            "hleImplemented": hle?.implementedImports ?? 0,
            "hleFunctionImports": hle?.functionImports ?? 0,
            "files": entries,
            "package": [
                "guestBundleID": bundleID,
                "entitlementsFile": "Guest.entitlements",
                "signerMustKeep": [
                    "com.apple.developer.kernel"
                        + ".extended-virtual-addressing",
                    "com.apple.developer.kernel.increased-memory-limit",
                ],
                "status": "no guest binary yet; package stage runs "
                    + "on Mac/CI after compile",
            ],
            "commands": [
                "python3 -m x360.compile_prep --export <export> "
                    + "--sample 3",
                "sh tools/compile_lifted.sh --dir <export> "
                    + "--jobs 8 --opt 1 --link <export>/guest-headless",
                "<export>/guest-headless <export>/basefile.pe",
                "sh tools/compile_lifted.sh --dir <export> --ios "
                    + "--jobs 8 --opt 1",
                "sh tools/package_guest_ipa.sh --export <export> "
                    + "--out Guest-unsigned.ipa",
            ],
        ]
        guard let manifestData = try? JSONSerialization.data(
            withJSONObject: manifest,
            options: [.prettyPrinted, .sortedKeys]),
              (try? manifestData.write(
                to: folder.appendingPathComponent(
                    "export-manifest.json"))) != nil else {
            return nil
        }
        let readme = """
        # \(profile.title) (\(profile.region)) — compile export

        Status: **\(linked ? "linked on-device (GuestCode.dylib), not boot-proven" : "not compiled, not packaged"), not playable.**
        iOS has no clang; this folder is the hand-off to Mac/CI.
        Coverage \(translated.coveragePercent)% / \
        \(translated.unimplemented) unimplemented means translated,
        not correct, compiled, or booted.

        Contents: lifted.h + \(translated.chunks) lifted-*.c chunks,
        runtime.c, hle.c, basefile.pe (boot image), default.xex,
        compile-manifest.json, export-manifest.json (SHA-256 per
        file), Guest.entitlements\(linked ? ", GuestCode.dylib + imports.bin (on-device link, docs/LINK.md)" : "").

        **Never commit this folder or the packaged IPA** — lifted C
        and basefile.pe are your game code.

        ## Compile + package (Mac/CI, from an AppleX360 checkout)

        ```sh
        python3 -m x360.compile_prep --export /path/to/\(folderName) --sample 3
        sh tools/compile_lifted.sh --dir /path/to/\(folderName) --jobs 8 --opt 1 \
            --link /path/to/\(folderName)/guest-headless
        /path/to/\(folderName)/guest-headless /path/to/\(folderName)/basefile.pe
        sh tools/compile_lifted.sh --dir /path/to/\(folderName) --ios --jobs 8 --opt 1
        sh tools/package_guest_ipa.sh --export /path/to/\(folderName) \\
            --out Guest-unsigned.ipa
        ```

        Prep passing = ready to attempt the compile test, not
        compiled/booted/playable. Headless boot loud-stub abort
        is expected first evidence (docs/COMPILE-TEST.md).

        Add `--weak-stubs` only for bring-up (log + return 0);
        a weak-stub boot is not proof the game runs.

        ## Sign

        The IPA is unsigned. Sign externally and **keep both
        entitlements** in Guest.entitlements (Extended Virtual
        Addressing + Increased Memory Limit) or the 4 GiB guest
        reservation breaks silently. Suggested bundle ID:
        \(bundleID)
        """
        guard (try? readme.write(
            to: folder.appendingPathComponent("BUILD-README.md"),
            atomically: true, encoding: .utf8)) != nil,
              (try? entitlements.write(
                to: folder.appendingPathComponent("Guest.entitlements"),
                atomically: true, encoding: .utf8)) != nil else {
            return nil
        }
        return Result(folderName: folderName,
                      files: entries.count + 3,
                      bytes: totalBytes,
                      manifestBytes: manifestData.count)
    }
}
