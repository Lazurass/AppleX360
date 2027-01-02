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
///   move into place. A failed package quarantines the previous
///   IPA to <title>-unsigned.ipa.stale (package() wrapper), so
///   a stale build can never be re-signed as the new one — the
///   beta99-102 version-skew crash was indistinguishable from a
///   fresh package for exactly that reason. One logged
///   exception: when free space only fits the new IPA after
///   removing the previous one, the preflight removes it first
///   instead of dying mid-zip (beta-87: silent restart ~3.5 min
///   into zipping a ~5.5 GB IPA, no progress logged).
/// - Provenance: the template's AX360Template.json stamp
///   (format 2, dispatch_format_version 2, known commit,
///   runtime_build_id) is validated before packaging, the
///   Documents template is never silently preferred over / used
///   instead of a mismatched embedded one, the linked
///   GuestCode.dylib must carry dispatch format version 2 in
///   its title_info, and the manifest records builder/template
///   commit, runtime_build_id, guestcode sha256 + dispatch row
///   count so a guest crash log names exactly what booted.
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
/// Game data: every file Extract pulled into
/// Documents/extracted/game/ is zipped straight into
/// Payload/<app>.app/GameData/<relpath> (the guest maps game:\
/// onto bundle GameData/), streamed from extracted/ — never
/// copied into staging, so multi-GB data exists on disk once
/// plus the IPA. No extracted game data (or no default.xex in
/// it) fails packaging loudly: a data-less IPA is the bug where
/// the guest booted and died opening its first game file.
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
                      linked: Bool, gameFiles: Int, gameBytes: Int64)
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

    /// Validated AX360Template.json provenance stamp (format 2,
    /// written by tools/embed_guest_template.sh). builder/
    /// template commit fall back to `commit` (same CI checkout)
    /// if a stamp predates those fields but is otherwise valid.
    struct TemplateStamp {
        let commit: String
        let builderCommit: String
        let templateCommit: String
        let runtimeBuildID: String
    }

    enum TemplateSelection {
        /// Template + validated stamp; `note` names a Documents
        /// template that was present but deliberately not used.
        case selected(URL, TemplateStamp, note: String?)
        /// No template anywhere: honest .noTemplate.
        case none
        /// A template exists but its stamp is missing/stale/
        /// incompatible: .failed with this reason, never a
        /// silent fallback to another (possibly older) shell.
        case invalid(String)
    }

    /// Parse + validate one template's stamp. Returns the stamp
    /// or a human-readable stale-template reason.
    private static func templateStamp(
        _ template: URL, label: String)
        -> (stamp: TemplateStamp?, problem: String?) {
        let stampURL = template.appendingPathComponent(
            "AX360Template.json")
        guard let data = try? Data(contentsOf: stampURL),
              let object = try? JSONSerialization.jsonObject(
                with: data),
              let stamp = object as? [String: Any] else {
            return (nil, "\(label) template has no readable "
                    + "AX360Template.json stamp (unstamped/"
                    + "pre-format-2 shell)")
        }
        func intField(_ key: String) -> Int? {
            (stamp[key] as? NSNumber)?.intValue
        }
        func stringField(_ key: String) -> String? {
            guard let value = stamp[key] as? String,
                  !value.isEmpty, value != "unknown"
            else { return nil }
            return value
        }
        let format = intField("format")
        guard format == 2 else {
            let shown = format.map { "\($0)" } ?? "missing"
            return (nil, "\(label) template stamp format "
                    + "\(shown) != 2 (stale template)")
        }
        let dispatchVersion = intField("dispatch_format_version")
        guard dispatchVersion == 2 else {
            let shown = dispatchVersion.map { "\($0)" }
                ?? "missing"
            return (nil, "\(label) template stamp "
                    + "dispatch_format_version \(shown) != 2 "
                    + "(stale template)")
        }
        guard let commit = stringField("commit") else {
            return (nil, "\(label) template stamp commit "
                    + "missing/unknown (unprovenanced template)")
        }
        guard let runtimeID = stringField("runtime_build_id"),
              runtimeID.count == 64,
              runtimeID.allSatisfy({ $0.isHexDigit }) else {
            return (nil, "\(label) template stamp "
                    + "runtime_build_id missing/not a sha256 "
                    + "digest (stale template)")
        }
        return (TemplateStamp(
            commit: commit,
            builderCommit: stringField("builder_commit") ?? commit,
            templateCommit: stringField("template_commit") ?? commit,
            runtimeBuildID: runtimeID), nil)
    }

    /// Guest player template selection with provenance gate.
    /// Embedded (CI) template is preferred. The Documents
    /// fallback is used ONLY when its stamp is valid AND there
    /// is no embedded template, or its stamp commit equals the
    /// embedded stamp commit — a dropped-in old shell must never
    /// silently shadow the builder's own runtime (that skew is
    /// the recurring beta99-102 crash). An existing template
    /// with an invalid stamp is .invalid, not .none, so the log
    /// distinguishes "stale template" from "no template".
    private static func templateSelection(docs: URL)
        -> TemplateSelection {
        let fm = FileManager.default
        func exists(_ url: URL?) -> URL? {
            guard let url,
                  fm.fileExists(atPath: url.appendingPathComponent(
                    "Info.plist").path) else { return nil }
            return url
        }
        let embedded = exists(Bundle.main.url(
            forResource: "GuestTemplate", withExtension: "app"))
        let dropped = exists(
            docs.appendingPathComponent("GuestTemplate.app"))

        if let embedded {
            let (stamp, problem) = templateStamp(
                embedded, label: "embedded")
            guard let stamp else {
                // Embedded exists but is stale/unprovenanced:
                // do not fall back to Documents — its commit
                // cannot be proven equal to the embedded one.
                return .invalid(
                    "stale template: \(problem ?? "invalid stamp")"
                    + " — update the builder app; refusing to "
                    + "package with an unprovenanced guest shell"
                    + (dropped != nil
                       ? " (Documents/GuestTemplate.app not used: "
                           + "cannot prove it matches the embedded "
                           + "template)"
                       : ""))
            }
            var note: String? = nil
            if let dropped {
                let (droppedStamp, droppedProblem) = templateStamp(
                    dropped, label: "Documents")
                if let droppedStamp,
                   droppedStamp.commit == stamp.commit {
                    note = "Documents/GuestTemplate.app matches "
                        + "embedded commit; using embedded template"
                } else {
                    note = "ignoring Documents/GuestTemplate.app "
                        + "("
                        + (droppedProblem
                           ?? "commit \(droppedStamp?.commit ?? "?")"
                               + " != embedded \(stamp.commit)")
                        + "); using embedded template"
                }
            }
            return .selected(embedded, stamp, note: note)
        }
        if let dropped {
            let (stamp, problem) = templateStamp(
                dropped, label: "Documents")
            guard let stamp else {
                return .invalid(
                    "stale template: \(problem ?? "invalid stamp")"
                    + " — replace Documents/GuestTemplate.app "
                    + "with a format-2 stamped template from the "
                    + "current builder; refusing to package")
            }
            return .selected(dropped, stamp, note: nil)
        }
        return .none
    }

    /// Dispatch identity of a linked GuestCode.dylib, parsed
    /// from its Mach-O __DATA segment: title_info sits at
    /// __DATA+24, version at __DATA+28, dispatchCount at
    /// __DATA+40 (GuestLinker / ax360rt.h layout). Nil = the
    /// file does not parse as that layout at all.
    private static func dispatchInfo(_ dylib: URL)
        -> (version: Int, rowCount: Int)? {
        guard let handle = try? FileHandle(
            forReadingFrom: dylib) else { return nil }
        defer { try? handle.close() }
        func read(at offset: UInt64, count: Int) -> Data? {
            do {
                try handle.seek(toOffset: offset)
            } catch {
                return nil
            }
            guard let data = try? handle.read(upToCount: count),
                  data.count == count else { return nil }
            return data
        }
        func le32(_ data: Data, _ at: Int) -> UInt32 {
            let base = data.startIndex + at
            return UInt32(data[base])
                | UInt32(data[base + 1]) << 8
                | UInt32(data[base + 2]) << 16
                | UInt32(data[base + 3]) << 24
        }
        func le64(_ data: Data, _ at: Int) -> UInt64 {
            UInt64(le32(data, at))
                | UInt64(le32(data, at + 4)) << 32
        }
        // mach_header_64 is 32 bytes; load commands follow.
        guard let header = read(at: 0, count: 32),
              le32(header, 0) == 0xFEED_FACF else { return nil }
        let commandCount = Int(le32(header, 16))
        let commandsBytes = Int(le32(header, 20))
        guard commandCount > 0, commandCount <= 512,
              commandsBytes >= 8, commandsBytes <= 1024 * 1024,
              let commands = read(at: 32, count: commandsBytes)
        else { return nil }
        var dataFileOff: UInt64? = nil
        var dataFileSize: UInt64 = 0
        var offset = 0
        for _ in 0..<commandCount {
            guard offset + 8 <= commandsBytes else { return nil }
            let command = le32(commands, offset)
            let commandSize = Int(le32(commands, offset + 4))
            guard commandSize >= 8,
                  offset + commandSize <= commandsBytes
            else { return nil }
            // LC_SEGMENT_64 (0x19): segname at +8 (16 bytes,
            // NUL-padded), fileoff at +40, filesize at +48.
            if command == 0x19, commandSize >= 72 {
                let nameBytes = (0..<16).map {
                    commands[commands.startIndex + offset + 8 + $0]
                }
                let name = String(
                    decoding: nameBytes.prefix { $0 != 0 },
                    as: UTF8.self)
                if name == "__DATA" {
                    dataFileOff = le64(commands, offset + 40)
                    dataFileSize = le64(commands, offset + 48)
                    break
                }
            }
            offset += commandSize
        }
        guard let dataFileOff, dataFileSize >= 48,
              let titleInfo = read(at: dataFileOff + 24, count: 24)
        else { return nil }
        // title_info: magic +0, version +4, entry +8,
        // imageBase +12, dispatchCount +16, externalCount +20.
        let version = Int(le32(titleInfo, 4))
        let rowCount = le32(titleInfo, 16)
        // Rows are 16 bytes after the 48-byte __DATA prefix
        // (hook slots + title_info); count must fit the segment.
        guard rowCount > 0,
              48 + UInt64(rowCount) * 16 <= dataFileSize
        else { return nil }
        return (version, Int(rowCount))
    }

    /// Fallback only: the IPA digest normally comes from
    /// ZipWriter hashing bytes as it writes them, so packaging
    /// no longer re-reads the whole multi-GB IPA afterwards.
    /// This re-reads a finished file when the staged size does
    /// not match what ZipWriter wrote.
    private static func sha256(_ url: URL) -> String? {
        guard let handle = try? FileHandle(forReadingFrom: url) else {
            return nil
        }
        defer { try? handle.close() }
        var hasher = SHA256()
        while true {
            // autoreleasepool per chunk: FileHandle.read bridges
            // through NSData, and without draining per chunk a
            // multi-GB pass piles up autoreleased buffers until
            // jetsam kills the app mid-package.
            let chunk = autoreleasepool {
                try? handle.read(upToCount: 4 * 1024 * 1024)
            }
            guard let chunk, !chunk.isEmpty else { break }
            hasher.update(data: chunk)
        }
        return hasher.finalize()
            .map { String(format: "%02x", $0) }.joined()
    }

    /// Package an unsigned guest IPA in Documents. Call OFF the
    /// main thread (copying basefile.pe + zipping). `progress`
    /// receives "[package] …" lines from this (background)
    /// thread — start, free-space preflight, throttled zip
    /// progress — so a multi-GB package is never silent; the
    /// caller hops to the main thread to display them.
    ///
    /// Failure quarantine: on .failed/.noTemplate any previous
    /// Documents/<title>-unsigned.ipa is renamed to
    /// <title>-unsigned.ipa.stale (replacing an older .stale),
    /// so yesterday's IPA can never be re-signed and mistaken
    /// for the build that just failed. Success is untouched.
    static func package(profile: Profiles.Profile,
                        titleID: String,
                        translated: Translator.Result,
                        hle: Hle.Result?,
                        progress: ((String) -> Void)? = nil)
        -> Outcome {
        let outcome = packageImpl(profile: profile,
                                  titleID: titleID,
                                  translated: translated,
                                  hle: hle, progress: progress)
        switch outcome {
        case .packaged(_, _, _, _, _, _):
            return outcome
        case .noTemplate, .failed(_):
            let fm = FileManager.default
            if let docs = fm.urls(for: .documentDirectory,
                                  in: .userDomainMask).first {
                let ipa = docs.appendingPathComponent(
                    "\(profile.title)-unsigned.ipa")
                let stale = docs.appendingPathComponent(
                    "\(profile.title)-unsigned.ipa.stale")
                if fm.fileExists(atPath: ipa.path) {
                    try? fm.removeItem(at: stale)
                    do {
                        try fm.moveItem(at: ipa, to: stale)
                        progress?("[package] package failed; "
                                  + "quarantined previous "
                                  + "\(ipa.lastPathComponent) -> "
                                  + "\(stale.lastPathComponent) "
                                  + "so it cannot be re-signed "
                                  + "as this build")
                    } catch {
                        progress?("[package] package failed and "
                                  + "quarantining previous "
                                  + "\(ipa.lastPathComponent) "
                                  + "failed: "
                                  + error.localizedDescription
                                  + " — do NOT sign it as this "
                                  + "build")
                    }
                }
            }
            return outcome
        }
    }

    private static func packageImpl(profile: Profiles.Profile,
                                    titleID: String,
                                    translated: Translator.Result,
                                    hle: Hle.Result?,
                                    progress: ((String) -> Void)? = nil)
        -> Outcome {
        let fm = FileManager.default
        guard let docs = fm.urls(for: .documentDirectory,
                                 in: .userDomainMask).first else {
            return .failed("no Documents directory")
        }
        let template: URL
        let stamp: TemplateStamp
        switch templateSelection(docs: docs) {
        case .none:
            return .noTemplate
        case .invalid(let reason):
            return .failed(reason)
        case .selected(let url, let selectedStamp, let note):
            template = url
            stamp = selectedStamp
            if let note {
                progress?("[package] " + note)
            }
            progress?("[package] template provenance: commit "
                      + "\(stamp.commit.prefix(12)) "
                      + "runtime_build_id "
                      + "\(stamp.runtimeBuildID.prefix(12))… "
                      + "dispatch_format_version 2")
        }
        let basefile = docs.appendingPathComponent(
            "extracted/basefile.pe")
        guard fm.fileExists(atPath: basefile.path) else {
            return .failed("basefile.pe missing")
        }

        let appName = profile.title

        func fileSize(_ url: URL) -> Int64 {
            ((try? fm.attributesOfItem(atPath: url.path))?[.size]
                as? NSNumber)?.int64Value ?? 0
        }
        // Linked guest code + import table, when the linker
        // produced them this build (stale outputs are cleared
        // before Compile; absence = honest export-only).
        let dylibSource = docs.appendingPathComponent(
            "GuestCode.dylib")
        let importsSource = docs.appendingPathComponent(
            "imports.bin")
        let dylibBytes = fileSize(dylibSource)
        let linked = dylibBytes > 0
        let importsBytes = fileSize(importsSource)
        // Provenance for the manifest; filled in the linked gate
        // below ("none"/0 = honest export-only, no guest code).
        var guestCodeSHA256 = "none"
        var dispatchRowCount = 0
        if linked {
            // A linked package without imports.bin STOPs in the
            // guest by construction; refuse here instead.
            guard importsBytes > 0 else {
                return .failed("GuestCode.dylib present but "
                               + "imports.bin missing — refusing "
                               + "to package unbootable guest code")
            }
            // Mach-O gate: MH_MAGIC_64 + arm64 + MH_DYLIB, so a
            // corrupt/truncated file never packages as linked.
            let header = (try? FileHandle(
                forReadingFrom: dylibSource))?.readData(ofLength: 16)
            func le32(_ data: Data, _ at: Int) -> UInt32 {
                UInt32(data[at]) | UInt32(data[at + 1]) << 8
                    | UInt32(data[at + 2]) << 16
                    | UInt32(data[at + 3]) << 24
            }
            guard let header, header.count == 16,
                  le32(header, 0) == 0xFEED_FACF,
                  le32(header, 4) == 0x0100_000C,
                  le32(header, 12) == 6 else {
                return .failed("GuestCode.dylib is not a valid "
                               + "arm64 MH_DYLIB (\(dylibBytes) "
                               + "bytes) — refusing to package")
            }
            // Dispatch-format gate: a GuestCode.dylib left over
            // from an older builder (title_info version != 2)
            // must never package against a format-2 runtime —
            // that silent skew is the beta99-102 crash. Parse
            // failure is likewise fatal, not "unknown".
            guard let dispatch = dispatchInfo(dylibSource) else {
                return .failed("stale GuestCode.dylib: cannot "
                               + "parse Mach-O __DATA/title_info "
                               + "dispatch identity (\(dylibBytes) "
                               + "bytes) — re-run Compile with the "
                               + "current builder; refusing to "
                               + "package")
            }
            guard dispatch.version == 2 else {
                return .failed("stale GuestCode.dylib: "
                               + "dispatch_format_version "
                               + "\(dispatch.version) != 2 "
                               + "(\(dispatch.rowCount) dispatch "
                               + "rows) — re-run Compile with the "
                               + "current builder; refusing to "
                               + "package old guest code against a "
                               + "format-2 runtime")
            }
            dispatchRowCount = dispatch.rowCount
            guard let digest = sha256(dylibSource) else {
                return .failed("GuestCode.dylib unreadable for "
                               + "sha256 provenance — refusing to "
                               + "package")
            }
            guestCodeSHA256 = digest
            progress?("[package] GuestCode.dylib provenance: "
                      + "sha256 \(digest.prefix(12))… "
                      + "dispatch_format_version 2, "
                      + "\(dispatchRowCount) dispatch rows")
        }

        // Game data, enumerated (not copied) from
        // Documents/extracted/game/: ZipWriter streams these
        // straight into Payload/<app>.app/GameData/<relpath>.
        // Missing/empty game data or no default.xex fails here,
        // before staging — never ship a data-less IPA again.
        // basefile.pe/imports.bin at the game root are reserved
        // names (our decrypted PE + import table live there), so
        // a game file/dir with either name is skipped and named
        // in the manifest instead of clobbering them.
        let gameRoot = docs.appendingPathComponent("extracted/game")
        var gameIsDir: ObjCBool = false
        guard fm.fileExists(atPath: gameRoot.path,
                            isDirectory: &gameIsDir),
              gameIsDir.boolValue else {
            return .failed("no extracted game data "
                           + "(Documents/extracted/game missing) — "
                           + "run Extract first; refusing to "
                           + "package a data-less IPA")
        }
        var gameExtras: [(zipName: String, sourceURL: URL,
                          isDir: Bool)] = []
        var gameFiles = 0
        var gameBytes: Int64 = 0
        var gameCollisions: [String] = []
        var hasDefaultXex = false
        do {
            func collectGame(_ dir: URL, prefix: String) throws {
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
                    let rel = prefix + child.lastPathComponent
                    let rootName = rel.split(separator: "/")
                        .first.map { String($0).lowercased() } ?? ""
                    if rootName == "basefile.pe"
                        || rootName == "imports.bin" {
                        if prefix.isEmpty {
                            gameCollisions.append(rel)
                        }
                        continue
                    }
                    let values = try? child.resourceValues(
                        forKeys: [.isRegularFileKey, .isDirectoryKey,
                                  .isSymbolicLinkKey])
                    let zipName = "Payload/\(appName).app/GameData/"
                        + rel
                    if values?.isDirectory == true {
                        gameExtras.append((zipName + "/", child, true))
                        try collectGame(child, prefix: rel + "/")
                    } else if values?.isRegularFile == true
                        || values?.isSymbolicLink == true {
                        gameExtras.append((zipName, child, false))
                        gameFiles += 1
                        gameBytes += fileSize(child)
                        if rel.lowercased() == "default.xex" {
                            hasDefaultXex = true
                        }
                    }
                }
            }
            try collectGame(gameRoot, prefix: "")
        } catch {
            return .failed("reading extracted game data failed: "
                           + error.localizedDescription)
        }
        guard gameFiles > 0 else {
            return .failed("extracted game data is empty "
                           + "(Documents/extracted/game has no "
                           + "files) — run Extract first; refusing "
                           + "to package a data-less IPA")
        }
        guard hasDefaultXex else {
            return .failed("extracted game data has no default.xex "
                           + "(\(gameFiles) files in "
                           + "Documents/extracted/game) — refusing "
                           + "to package an IPA the guest cannot "
                           + "boot")
        }

        let staging = docs.appendingPathComponent(
            ".package-staging-\(titleID)")
        let payload = staging.appendingPathComponent("Payload")
        let app = payload.appendingPathComponent("\(appName).app")
        let fileName = "\(appName)-unsigned.ipa"
        let destination = docs.appendingPathComponent(fileName)

        progress?("[package] packaging \(gameFiles) game files, "
                  + "\(gameBytes) bytes into GameData/"
                  + (linked
                     ? " + linked GuestCode.dylib "
                         + "(\(dylibBytes) bytes)"
                     : " (export-only)")
                  + "…")

        // A crashed/killed run can leave a multi-GB staged IPA
        // behind; it is deleted before staging anyway, so do it
        // before the free-space preflight or its bytes would
        // count against us (and could cost the previous IPA).
        func treeBytes(_ url: URL) -> Int64 {
            // Manual walk, not fm.enumerator: the enumerator
            // does not descend into .app packages on iOS.
            guard let children = try? fm.contentsOfDirectory(
                at: url,
                includingPropertiesForKeys: [.isDirectoryKey],
                options: []) else {
                return fileSize(url)
            }
            var total: Int64 = 0
            for child in children {
                let isDir = (try? child.resourceValues(
                    forKeys: [.isDirectoryKey]))?.isDirectory
                    == true
                total += isDir ? treeBytes(child)
                    : fileSize(child)
            }
            return total
        }
        if fm.fileExists(atPath: staging.path) {
            progress?("[package] removing stale staging from a "
                      + "previous run (\(treeBytes(staging)) "
                      + "bytes)…")
            try? fm.removeItem(at: staging)
        }

        // Free-space preflight: peak extra disk is the staged
        // copies (template + basefile.pe + dylib + imports.bin)
        // PLUS the IPA being zipped beside them; the extracted
        // game tree already exists and is not counted. Store
        // method, so the IPA is the payload sum plus per-entry
        // headers — estimated generously, then padded.
        let templateBytes = treeBytes(template)
        let basefileBytes = fileSize(basefile)
        let overhead = Int64(gameFiles + 1024) * 512
            + 16 * 1024 * 1024
        let estimatedIPA = gameBytes + basefileBytes
            + dylibBytes + importsBytes + templateBytes + overhead
        let stagedCopies = templateBytes + basefileBytes
            + dylibBytes + importsBytes
        let needed = estimatedIPA + stagedCopies
        let volume = try? docs.resourceValues(forKeys: [
            .volumeAvailableCapacityForImportantUsageKey,
            .volumeAvailableCapacityKey,
        ])
        var freeBytes: Int64? = nil
        if let volume {
            freeBytes =
                volume.volumeAvailableCapacityForImportantUsage
                ?? volume.volumeAvailableCapacity
                    .map { Int64($0) }
        }
        if let freeBytes {
            if freeBytes >= needed {
                progress?("[package] free space \(freeBytes) "
                          + "bytes, need ~\(needed) bytes "
                          + "(IPA ~\(estimatedIPA) + staged "
                          + "copies ~\(stagedCopies))")
            } else {
                let oldBytes = fileSize(destination)
                if oldBytes > 0,
                   freeBytes + oldBytes >= needed {
                    // Only fits without the previous IPA (next
                    // run that is ~5.5 GB, not 144 MB): remove
                    // it up front and say so, instead of dying
                    // mid-zip with both half-written.
                    progress?("[package] free space "
                              + "\(freeBytes) bytes < need "
                              + "~\(needed) bytes; removing "
                              + "previous IPA (\(oldBytes) "
                              + "bytes) to fit — it will not "
                              + "survive a failed package")
                    do {
                        try fm.removeItem(at: destination)
                    } catch {
                        return .failed(
                            "not enough free space: need "
                            + "~\(needed) bytes, free "
                            + "\(freeBytes) bytes, and removing "
                            + "the previous IPA failed: "
                            + error.localizedDescription)
                    }
                } else {
                    return .failed(
                        "not enough free space to package: need "
                        + "~\(needed) bytes (IPA "
                        + "~\(estimatedIPA) + staged copies "
                        + "~\(stagedCopies)), free "
                        + "\(freeBytes) bytes"
                        + (oldBytes > 0
                           ? "; previous IPA is \(oldBytes) "
                               + "bytes and removing it still "
                               + "would not fit, left untouched"
                           : "")
                        + " — free up space and retry")
                }
            }
        } else {
            progress?("[package] free space unknown (volume "
                      + "capacity unavailable), need ~\(needed) "
                      + "bytes; proceeding")
        }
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
            // Only basefile.pe/imports.bin are staged here; the
            // extracted game tree is streamed into GameData/ by
            // ZipWriter (gameExtras), never copied into staging.
            // Clear any GameData the template shipped so nothing
            // stale can shadow an extracted game file.
            // A template must never ship guest code: clear any
            // stale Frameworks/GuestCode.dylib so export-only
            // packages cannot boot a wrong-title dylib and linked
            // injection cannot collide.
            try? fm.removeItem(at: app.appendingPathComponent(
                "Frameworks/GuestCode.dylib"))
            let gameData = app.appendingPathComponent("GameData")
            try? fm.removeItem(at: gameData)
            try fm.createDirectory(at: gameData,
                                   withIntermediateDirectories: true)
            try fm.copyItem(
                at: basefile,
                to: gameData.appendingPathComponent("basefile.pe"))
            // dylibSource/importsSource/linked computed above,
            // before staging.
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
                // Provenance (GuestBoot logs these verbatim into
                // the crash log; a crash without them is
                // unattributable to a builder/template/dylib).
                "builder_commit": stamp.builderCommit,
                "template_commit": stamp.templateCommit,
                "runtime_build_id": stamp.runtimeBuildID,
                "dispatch_format_version": 2,
                "guestcode_sha256": guestCodeSHA256,
                "guestcode_bytes": dylibBytes,
                "dispatch_row_count": dispatchRowCount,
                "importsBin": importsBytes > 0,
                "gameData": "GameData/",
                "gameFiles": gameFiles,
                "gameBytes": gameBytes,
                "gameDataCollisionsSkipped": gameCollisions,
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
            // untouched until the new one is proven, unless the
            // free-space preflight already removed it to fit.
            let stagedIPA = staging.appendingPathComponent(
                "staged.ipa")
            let zipped = try ZipWriter.zip(
                directory: staging, rootName: "Payload",
                to: stagedIPA, extraEntries: gameExtras,
                progress: { progress?("[package] " + $0) })
            let entries = zipped.entries
            var required = [
                "Payload/\(appName).app/Info.plist",
                "Payload/\(appName).app/\(executable)",
                "Payload/\(appName).app/GameData/basefile.pe",
                "Payload/\(appName).app/GameData/default.xex",
                "Payload/\(appName).app/ExportedGame/manifest.json",
                // Provenance stamp must travel into the guest
                // IPA; GuestBoot reads it beside the manifest.
                "Payload/\(appName).app/AX360Template.json",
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
            // Case-insensitive: the disc's default.xex may be
            // cased Default.xex; the entry keeps the disc casing.
            let entryKeys = Set(entries.map { $0.lowercased() })
            for name in required
            where !entryKeys.contains(name.lowercased()) {
                let sample = entries.prefix(5)
                    .joined(separator: ", ")
                return .failed(
                    "IPA missing \(name) "
                    + "(\(entries.count) entries: \(sample))")
            }
            let size = fileSize(stagedIPA)
            guard size > 0 else {
                return .failed("staged IPA unreadable")
            }
            // Digest was computed during the zip write; only
            // re-read the whole IPA if its size disagrees with
            // what ZipWriter wrote (truncated/corrupt staging).
            let digest: String
            if UInt64(size) == zipped.bytes {
                digest = zipped.sha256
            } else if let fallback = sha256(stagedIPA) {
                progress?("[package] staged IPA size \(size) "
                          + "!= zipped \(zipped.bytes) bytes; "
                          + "re-hashed from disk")
                digest = fallback
            } else {
                return .failed("staged IPA unreadable")
            }
            progress?("[package] zip done: \(entries.count) "
                      + "entries, \(size) bytes, sha256 "
                      + "\(digest.prefix(16))…; moving into place")
            try? fm.removeItem(at: destination)
            try fm.moveItem(at: stagedIPA, to: destination)
            return .packaged(fileName: fileName, bytes: size,
                             sha256: digest, linked: linked,
                             gameFiles: gameFiles,
                             gameBytes: gameBytes)
        } catch {
            return .failed(error.localizedDescription)
        }
    }
}

/// Minimal streaming ZIP writer (store method, no compression):
/// enough for an unsigned IPA the external signer re-zips anyway.
///
/// ZIP64: a full game tree pushes the IPA past 4 GiB, so sizes
/// and local-header offsets >= 0xFFFFFFFF go in ZIP64 extra
/// fields (local + central, version needed 45), and the ZIP64
/// end-of-central-directory record + locator are written when
/// the central directory offset/size or the entry count
/// (>= 0xFFFF) overflow the classic EOCD. No entry is refused
/// for size.
enum ZipWriter {
    enum ZipError: Error {
        case nameTooLong(String)
        case sizeMismatch(String)
    }

    /// Slicing-by-8 CRC32 tables (reflected polynomial
    /// 0xEDB88320, same CRC as the old byte-at-a-time loop —
    /// that loop over ~5.5 GB was one of the beta-87 package
    /// costs). Table 0 is the standard table; table k advances
    /// a byte k extra positions:
    ///   table[k][i] = (table[k-1][i] >> 8)
    ///                 ^ table[0][table[k-1][i] & 0xFF]
    private static let crcTables: [[UInt32]] = {
        let base: [UInt32] = (0..<256).map { i in
            var crc = UInt32(i)
            for _ in 0..<8 {
                crc = (crc & 1) != 0
                    ? (crc >> 1) ^ 0xEDB88320 : crc >> 1
            }
            return crc
        }
        var tables = [base]
        for _ in 1..<8 {
            let previous = tables[tables.count - 1]
            tables.append(previous.map {
                ($0 >> 8) ^ base[Int($0 & 0xFF)]
            })
        }
        return tables
    }()

    /// CRC32 update, seed/final XOR handled by the caller
    /// (seed 0xFFFFFFFF in, ^ 0xFFFFFFFF out, as before).
    /// Eight bytes per step: XOR the running CRC into the low
    /// 4 bytes of a little-endian 64-bit load, then combine
    /// one table per byte, furthest-advanced byte (first in
    /// the stream, lowest address) through table 7 down to
    /// table 0. Tail bytes use the standard table-0 step.
    private static func crc32(_ data: Data, seed: UInt32)
        -> UInt32 {
        var crc = seed
        data.withUnsafeBytes { raw in
            let count = raw.count
            var index = 0
            while index + 8 <= count {
                let word = UInt64(littleEndian:
                    raw.loadUnaligned(fromByteOffset: index,
                                      as: UInt64.self))
                let mixed = UInt64(crc) ^ word
                crc = crcTables[7][Int(mixed & 0xFF)]
                    ^ crcTables[6][Int((mixed >> 8) & 0xFF)]
                    ^ crcTables[5][Int((mixed >> 16) & 0xFF)]
                    ^ crcTables[4][Int((mixed >> 24) & 0xFF)]
                    ^ crcTables[3][Int((mixed >> 32) & 0xFF)]
                    ^ crcTables[2][Int((mixed >> 40) & 0xFF)]
                    ^ crcTables[1][Int((mixed >> 48) & 0xFF)]
                    ^ crcTables[0][Int((mixed >> 56) & 0xFF)]
                index += 8
            }
            while index < count {
                crc = crcTables[0][
                    Int((crc ^ UInt32(raw[index])) & 0xFF)]
                    ^ (crc >> 8)
                index += 1
            }
        }
        return crc
    }

    /// Zip `directory/rootName` recursively, merged with
    /// `extraEntries` streamed from wherever they already live
    /// (extracted game data: copying multi-GB files into staging
    /// just to zip them would triple their disk footprint).
    /// Returns entry names.
    ///
    /// Manual contentsOfDirectory walk, NOT FileManager.enumerator:
    /// the enumerator treats `<Name>.app` as a package and does not
    /// descend into it on iOS, so the first on-device package
    /// produced an IPA with no Payload/<Name>.app/Info.plist (or
    /// anything else from inside the app). Relative names are
    /// carried through the recursion, so /var vs /private/var
    /// symlink prefixes can never corrupt entry names either.
    ///
    /// On a case-insensitive name clash (trailing slash ignored)
    /// the staged entry wins over an extra, and the first extra
    /// wins over later extras — duplicate names in one archive
    /// would extract unpredictably.
    ///
    /// Every byte written is fed to a SHA-256 hasher as it goes
    /// out, and the digest + byte count are returned with the
    /// entry names: the caller never re-reads the finished
    /// multi-GB archive just to hash it. `progress` is called
    /// on the caller's thread, throttled to every 256 MB
    /// written or 100 entries finished (plus once at the
    /// start), so packaging is never silent for minutes.
    static func zip(directory: URL, rootName: String,
                    to output: URL,
                    extraEntries: [(zipName: String,
                                    sourceURL: URL,
                                    isDir: Bool)] = [],
                    progress: ((String) -> Void)? = nil) throws
        -> (entries: [String], bytes: UInt64, sha256: String) {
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
        func dedupeKey(_ name: String) -> String {
            var key = name.lowercased()
            if key.hasSuffix("/") { key.removeLast() }
            return key
        }
        var seenNames = Set(files.map { dedupeKey($0.name) })
        for extra in extraEntries {
            var name = extra.zipName
            if extra.isDir && !name.hasSuffix("/") { name += "/" }
            let key = dedupeKey(name)
            if seenNames.contains(key) { continue }
            seenNames.insert(key)
            files.append((name, extra.sourceURL, extra.isDir))
        }
        files.sort { $0.name < $1.name }

        fm.createFile(atPath: output.path, contents: nil)
        let handle = try FileHandle(forWritingTo: output)
        defer { try? handle.close() }
        var offset: UInt64 = 0
        var central = Data()
        var hasher = SHA256()
        var entriesDone = 0
        var lastProgressOffset: UInt64 = 0
        var lastProgressEntry = 0
        func reportProgress(force: Bool = false) {
            guard force
                || offset - lastProgressOffset
                    >= 256 * 1024 * 1024
                || entriesDone - lastProgressEntry >= 100
            else { return }
            lastProgressOffset = offset
            lastProgressEntry = entriesDone
            progress?("zipping \(entriesDone)/\(files.count) "
                      + "entries, \(offset) bytes written…")
        }
        func write(_ data: Data) throws {
            try handle.write(contentsOf: data)
            // Hash exactly what was written, in write order:
            // headers, file bytes, central directory, EOCD.
            hasher.update(data: data)
            offset += UInt64(data.count)
            reportProgress()
        }
        reportProgress(force: true)
        func u16(_ value: UInt16) -> Data {
            var v = value.littleEndian
            return Data(bytes: &v, count: 2)
        }
        func u32(_ value: UInt32) -> Data {
            var v = value.littleEndian
            return Data(bytes: &v, count: 4)
        }
        func u64(_ value: UInt64) -> Data {
            var v = value.littleEndian
            return Data(bytes: &v, count: 8)
        }
        // 0xFFFFFFFF in a classic field means "real value is in
        // the ZIP64 extra field", so that value itself saturates.
        func sat32(_ value: UInt64) -> UInt32 {
            value >= 0xFFFF_FFFF ? 0xFFFF_FFFF : UInt32(value)
        }
        func zip64Extra(_ values: [UInt64]) -> Data {
            if values.isEmpty { return Data() }
            var extra = Data()
            extra += u16(0x0001)               // ZIP64 extra id
            extra += u16(UInt16(values.count * 8))
            for value in values { extra += u64(value) }
            return extra
        }
        for file in files {
            let attrs = try? fm.attributesOfItem(
                atPath: file.url.path)
            // Preserve the executable bit (guest binary); a flat
            // 0644 IPA can install with a non-executable main binary.
            let perms = (attrs?[.posixPermissions] as? NSNumber)?
                .intValue ?? 0o644
            let mode: UInt32 = file.isDir ? 0o040755
                : (perms & 0o111) != 0 ? 0o100755 : 0o100644
            // CRC pass (streamed), then copy pass. Size comes
            // from the open file, not attributes, so a symlinked
            // entry is measured by its target's bytes.
            var size: UInt64 = 0
            var crc: UInt32 = 0
            if !file.isDir {
                let reader = try FileHandle(
                    forReadingFrom: file.url)
                size = try reader.seekToEnd()
                try reader.seek(toOffset: 0)
                crc = 0xFFFF_FFFF
                var counted: UInt64 = 0
                var lastCRCReport: UInt64 = 0
                while true {
                    // autoreleasepool per chunk (see sha256
                    // fallback): draining here keeps one chunk
                    // alive at a time instead of autoreleased
                    // buffers for the whole file. The chunk
                    // itself is retained by the local and
                    // released at the end of the iteration.
                    let chunk = try autoreleasepool {
                        try reader.read(
                            upToCount: 4 * 1024 * 1024)
                    }
                    guard let chunk, !chunk.isEmpty else {
                        break
                    }
                    crc = crc32(chunk, seed: crc)
                    counted += UInt64(chunk.count)
                    // Heartbeat inside one huge file's CRC pass,
                    // where no bytes are written yet.
                    if counted - lastCRCReport
                        >= 512 * 1024 * 1024 {
                        lastCRCReport = counted
                        progress?("CRC \(file.name): "
                                  + "\(counted)/\(size) bytes…")
                    }
                }
                try? reader.close()
                crc ^= 0xFFFF_FFFF
                guard counted == size else {
                    throw ZipError.sizeMismatch(file.name)
                }
            }
            let nameData = Data(file.name.utf8)
            guard nameData.count <= 0xFFFF else {
                throw ZipError.nameTooLong(file.name)
            }
            let localOffset = offset
            let sizeOverflows = size >= 0xFFFF_FFFF
            let offsetOverflows = localOffset >= 0xFFFF_FFFF
            // Local header: ZIP64 extra carries uncompressed then
            // compressed size (store method: equal). The local
            // header has no offset field, so an overflowing
            // offset only affects the central entry.
            let localExtra = sizeOverflows
                ? zip64Extra([size, size]) : Data()
            let localVersion: UInt16 = sizeOverflows ? 45 : 20
            var header = Data()
            header += u32(0x04034b50)          // local file header
            header += u16(localVersion)        // version needed
            header += u16(0x0800)              // UTF-8 names
            header += u16(0)                   // store
            header += u16(0) + u16(0x21)       // time/date (1980)
            header += u32(crc)
            header += u32(sat32(size))         // compressed
            header += u32(sat32(size))         // uncompressed
            header += u16(UInt16(nameData.count))
            header += u16(UInt16(localExtra.count))
            header += nameData
            header += localExtra
            try write(header)
            if !file.isDir {
                let copier = try FileHandle(
                    forReadingFrom: file.url)
                var copied: UInt64 = 0
                while true {
                    let chunk = try autoreleasepool {
                        try copier.read(
                            upToCount: 4 * 1024 * 1024)
                    }
                    guard let chunk, !chunk.isEmpty else {
                        break
                    }
                    try write(chunk)
                    copied += UInt64(chunk.count)
                }
                try? copier.close()
                guard copied == size else {
                    throw ZipError.sizeMismatch(file.name)
                }
            }

            // Central entry: ZIP64 extra values in spec order —
            // uncompressed, compressed, local header offset —
            // each present only when its classic field saturated.
            var centralValues: [UInt64] = []
            if sizeOverflows { centralValues += [size, size] }
            if offsetOverflows { centralValues.append(localOffset) }
            let centralExtra = zip64Extra(centralValues)
            let centralVersion: UInt16 = centralValues.isEmpty
                ? 20 : 45
            var entry = Data()
            entry += u32(0x02014b50)           // central directory
            entry += u16(0x0300 | centralVersion) // made by Unix
            entry += u16(centralVersion)       // version needed
            entry += u16(0x0800)
            entry += u16(0)
            entry += u16(0) + u16(0x21)
            entry += u32(crc)
            entry += u32(sat32(size))
            entry += u32(sat32(size))
            entry += u16(UInt16(nameData.count))
            entry += u16(UInt16(centralExtra.count))
            entry += u16(0) + u16(0)          // comment/disk start
            entry += u16(0)                    // internal attrs
            entry += u32(mode << 16)           // external attrs
            entry += u32(sat32(localOffset))
            entry += nameData
            entry += centralExtra
            central += entry
            entriesDone += 1
            reportProgress()
        }
        let centralOffset = offset
        let centralSize = UInt64(central.count)
        try write(central)
        // ZIP64 EOCD + locator when any classic EOCD field would
        // saturate; the classic EOCD still follows, with
        // saturated fields pointing readers at the ZIP64 record.
        if files.count >= 0xFFFF
            || centralSize >= 0xFFFF_FFFF
            || centralOffset >= 0xFFFF_FFFF {
            let zip64Offset = offset
            var record = Data()
            record += u32(0x06064b50)          // ZIP64 EOCD
            record += u64(44)                  // size after this field
            record += u16(0x032D)              // made by Unix, v45
            record += u16(45)                  // version needed
            record += u32(0)                   // this disk
            record += u32(0)                   // disk with central dir
            record += u64(UInt64(files.count)) // entries this disk
            record += u64(UInt64(files.count)) // entries total
            record += u64(centralSize)
            record += u64(centralOffset)
            try write(record)
            var locator = Data()
            locator += u32(0x07064b50)         // ZIP64 EOCD locator
            locator += u32(0)                  // disk with ZIP64 EOCD
            locator += u64(zip64Offset)
            locator += u32(1)                  // total disks
            try write(locator)
        }
        var end = Data()
        end += u32(0x06054b50)                 // end of central dir
        end += u16(0) + u16(0)
        end += u16(UInt16(min(files.count, 0xFFFF)))
        end += u16(UInt16(min(files.count, 0xFFFF)))
        end += u32(sat32(centralSize))
        end += u32(sat32(centralOffset))
        end += u16(0)
        try write(end)
        let digest = hasher.finalize()
            .map { String(format: "%02x", $0) }.joined()
        return (entries: files.map { $0.name },
                bytes: offset, sha256: digest)
    }
}
