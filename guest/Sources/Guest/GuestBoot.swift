import Foundation

/// Always-linked generic guest runtime (Runtime/ax360rt_*.c,
/// docs/LINK.md Build A). Boot dlopens Frameworks/GuestCode.dylib
/// (on-device linker output), loads GameData/basefile.pe +
/// GameData/imports.bin, and dispatches the guest entry on a
/// background thread. A guest fault / loud HLE stub is recovered
/// in-process by the runtime guard and surfaced here as a CRASH
/// status + Documents/applex360-crash.log (Files-visible) instead
/// of killing the app with invisible stderr diag. Recovery
/// poisons the process (HLE mutexes may stay locked): no
/// same-process retry, relaunch to retry. First-boot diag is the
/// evidence, not a playable claim (playable:false until a signed
/// guest boots on device).
///
/// States, honestly distinguished:
///  - bare-template: no GameData/basefile.pe, no GuestCode.dylib
///  - runtime-no-code: basefile packaged, GuestCode.dylib absent
///    (linker has not run) — STOP, no fake boot
///  - code-present: dylib + basefile + imports.bin +
///    GameData/default.xex all packaged (default.xex absent =
///    data-less IPA: STOP, never boot it silently — that exact
///    package crashed in BINK with no game files to open)
/// Writable guest mounts (cache:/hdd:/...) + the game:\ overlay
/// live in Documents/GameSave ($APPLEX360_SAVE_DIR); GameData in
/// the bundle stays read-only.
/// Mac route: if lifted objects were linked into the executable by
/// tools/package_guest_ipa.sh (applex360_boot present via dlsym)
/// and no dylib is packaged, boot uses that symbol instead; the
/// ax360rt_* runtime coexists with it by symbol prefix.
@_silgen_name("ax360rt_boot")
private func ax360rtBoot(
    _ image: UnsafePointer<UInt8>, _ size: UInt,
    _ dylibPath: UnsafePointer<CChar>,
    _ importsPath: UnsafePointer<CChar>) -> Int32

@_silgen_name("ax360rt_last_error")
private func ax360rtLastError() -> UnsafePointer<CChar>?

@_silgen_name("ax360rt_crash_status")
private func ax360rtCrashStatus() -> UnsafePointer<CChar>?

@_silgen_name("ax360rt_boot_status")
private func ax360rtBootStatus() -> UnsafePointer<CChar>?

enum GuestBoot {

    private typealias MacBootFn = @convention(c) (
        UnsafePointer<UInt8>, Int) -> Int32

    private static let lock = NSLock()
    private static var started = false
    private static var lastResult: String?

    private static var gameDataDir: URL? {
        Bundle.main.resourceURL?.appendingPathComponent("GameData")
    }
    private static var basefileURL: URL? {
        gameDataDir?.appendingPathComponent("basefile.pe")
    }
    private static var importsURL: URL? {
        gameDataDir?.appendingPathComponent("imports.bin")
    }
    /// Packaged game files land in GameData/<relpath>; the xex
    /// at its root is the cheap proof game data was packaged at
    /// all (basefile.pe alone boots into a data-less crash).
    private static var defaultXexURL: URL? {
        gameDataDir?.appendingPathComponent("default.xex")
    }
    private static var hasGameData: Bool { exists(defaultXexURL) }
    private static let noGameDataStop =
        "STOP: GuestCode.dylib + basefile.pe packaged but "
        + "GameData/default.xex missing — no game data packaged "
        + "(data-less IPA). Repackage with the new builder. "
        + "No fake boot."
    /// Writable save/overlay root, handed to HLE via
    /// $APPLEX360_SAVE_DIR before boot. Documents is
    /// Files-visible, so saves/overlay patches are inspectable.
    private static var saveDirURL: URL? {
        FileManager.default.urls(for: .documentDirectory,
                                 in: .userDomainMask).first?
            .appendingPathComponent("GameSave")
    }
    private static var dylibURL: URL {
        Bundle.main.bundleURL
            .appendingPathComponent("Frameworks/GuestCode.dylib")
    }
    private static func exists(_ url: URL?) -> Bool {
        guard let url else { return false }
        return FileManager.default.fileExists(atPath: url.path)
    }
    private static var macBootSymbol: MacBootFn? {
        // RTLD_DEFAULT == nil handle on Darwin.
        guard let sym = dlsym(nil, "applex360_boot") else { return nil }
        return unsafeBitCast(sym, to: MacBootFn.self)
    }

    /// Crash dump target, handed to the runtime via
    /// $APPLEX360_CRASH_LOG before boot. Documents is exposed in
    /// Files (UIFileSharingEnabled in project.yml).
    static let crashLogName = "applex360-crash.log"
    private static var crashLogURL: URL? {
        FileManager.default.urls(for: .documentDirectory,
                                 in: .userDomainMask).first?
            .appendingPathComponent(crashLogName)
    }

    /// Packaged provenance: ExportedGame/manifest.json (written
    /// by OnDevicePackage) + AX360Template.json (template stamp
    /// from tools/embed_guest_template.sh), both at the bundle
    /// root of a packaged guest. A crash log without these is
    /// unattributable — the beta99-102 skew crash could not be
    /// tied to a builder/template/dylib from its log alone.
    private static var manifestURL: URL {
        Bundle.main.bundleURL
            .appendingPathComponent("ExportedGame/manifest.json")
    }
    private static var templateStampURL: URL {
        Bundle.main.bundleURL
            .appendingPathComponent("AX360Template.json")
    }
    private static func jsonObject(_ url: URL) -> [String: Any]? {
        guard let data = try? Data(contentsOf: url),
              let object = try? JSONSerialization.jsonObject(
                with: data)
        else { return nil }
        return object as? [String: Any]
    }
    /// (provenance line for the crash-log header, manifest
    /// dispatch_format_version if present). Manifest fields win;
    /// the template stamp backs up builder/template/runtime;
    /// anything absent is "unknown", never invented.
    private static func provenance()
        -> (line: String, dispatchFormatVersion: Int?) {
        let manifest = jsonObject(manifestURL)
        let stamp = jsonObject(templateStampURL)
        func field(_ keys: [String],
                   in dicts: [[String: Any]?]) -> String {
            for dict in dicts {
                guard let dict else { continue }
                for key in keys {
                    if let value = dict[key] as? String,
                       !value.isEmpty {
                        return value
                    }
                    if let value = dict[key] as? NSNumber {
                        return value.stringValue
                    }
                }
            }
            return "unknown"
        }
        let line = "[applex360] provenance"
            + " builder_commit="
            + field(["builder_commit", "commit"],
                    in: [manifest, stamp])
            + " template_commit="
            + field(["template_commit", "commit"],
                    in: [manifest, stamp])
            + " runtime_build_id="
            + field(["runtime_build_id"], in: [manifest, stamp])
            + " guestcode_sha256="
            + field(["guestcode_sha256"], in: [manifest])
            + " dispatch_format_version="
            + field(["dispatch_format_version"], in: [manifest])
            + " dispatch_row_count="
            + field(["dispatch_row_count"], in: [manifest])
            + " playable:false"
        let version = (manifest?["dispatch_format_version"]
            as? NSNumber)?.intValue
        return (line, version)
    }

    /// Point the runtime crash dump at Documents/
    /// applex360-crash.log and start it fresh with the boot +
    /// provenance header. Rotates the previous boot's log aside:
    /// appending forever made stale evidence look current.
    /// Runtime redirects stderr into this file and heartbeats
    /// into it, so a hang/kill still leaves the full boot trace
    /// in Files. Must run before ax360rt_boot installs its
    /// handler.
    private static func prepareCrashLog(provenanceLine: String) {
        guard let crashLogURL else { return }
        setenv("APPLEX360_CRASH_LOG", crashLogURL.path, 1)
        let prevURL = crashLogURL.deletingLastPathComponent()
            .appendingPathComponent("applex360-crash.prev.log")
        try? FileManager.default.removeItem(at: prevURL)
        try? FileManager.default.moveItem(at: crashLogURL,
                                          to: prevURL)
        FileManager.default.createFile(
            atPath: crashLogURL.path,
            contents: Data(("[applex360] boot log\n"
                            + provenanceLine + "\n").utf8))
    }

    /// Recovered-crash line, or nil. Deliberately does NOT start
    /// with STOP: GuestView offers "Play again" on STOP, and a
    /// recovered crash poisons the process — retry means
    /// relaunching the app, not pressing Play again.
    private static var crashStatusLine: String? {
        guard let summary = ax360rtCrashStatus()
            .map({ String(cString: $0) }), !summary.isEmpty
        else { return nil }
        return "CRASH recovered: \(summary) — relaunch app to "
            + "retry. Log: \(crashLogName) (Files). playable:false"
    }

    static var status: String {
        if let crash = crashStatusLine { return crash }
        // Live heartbeat (elapsed + call counts + last import):
        // a hang must show progress evidence, not a frozen
        // "Booting…" line (beta-88). HANG? prefix comes from
        // the runtime watchdog; never STOP (no Play-again into
        // a live guest).
        if let beat = ax360rtBootStatus()
            .map({ String(cString: $0) }), !beat.isEmpty {
            return beat
        }
        lock.lock()
        let result = lastResult
        lock.unlock()
        if let result { return result }
        let hasBasefile = exists(basefileURL)
        let hasDylib = exists(dylibURL)
        switch (hasBasefile, hasDylib) {
        case (false, false):
            return "bare-template: runtime linked, no game packaged "
                + "(no GameData/basefile.pe, no GuestCode.dylib)"
        case (true, false) where macBootSymbol != nil:
            return "Mac-linked guest objects present "
                + "(applex360_boot) — boot is bring-up, loud stubs abort"
        case (true, false):
            return "runtime-no-code: basefile.pe packaged but "
                + "Frameworks/GuestCode.dylib absent — on-device "
                + "linker has not run. No fake boot."
        case (false, true):
            return "STOP: GuestCode.dylib packaged but "
                + "GameData/basefile.pe missing — repackage."
        case (true, true) where !exists(importsURL):
            return "STOP: GuestCode.dylib + basefile.pe packaged "
                + "but GameData/imports.bin missing — builder must "
                + "write it (guest/README.md format)."
        case (true, true) where !hasGameData:
            return noGameDataStop
        case (true, true):
            return "code-present: GuestCode.dylib + basefile.pe + "
                + "imports.bin + GameData/default.xex packaged "
                + "(game data present) — boot is bring-up, crash "
                + "diag is recovered + logged, playable:false"
        }
    }

    private static func record(_ line: String) {
        lock.lock()
        lastResult = line
        lock.unlock()
    }

    /// Returns a status line; boot itself runs detached because the
    /// guest entry never returns on success. Synchronous STOPs are
    /// returned directly; runtime failures (dlopen/dlerror, bad
    /// title info, reserve) land in `status` via ax360rt_last_error
    /// and the [applex360] boot log lines. A recovered guest crash
    /// (boot code -9) lands as the CRASH line and keeps
    /// started=true: the process is poisoned, relaunch to retry.
    static func start() -> String {
        if let crash = crashStatusLine { return crash }
        lock.lock()
        if started {
            let result = lastResult
            lock.unlock()
            return result ?? "Guest boot already started — see "
                + "[applex360] boot log / crash diag."
        }
        // Claim atomically: two Play taps must never boot twice
        // into the same guest reservation/HLE state. Synchronous
        // STOP paths below clear the claim before returning.
        started = true
        lock.unlock()
        func unclaim() {
            lock.lock(); started = false; lock.unlock()
        }

        // Provenance gate, before any boot: a packaged manifest
        // naming a dispatch format this runtime does not speak
        // is a stale package (old dylib/template skew) — STOP
        // loudly with the provenance in the crash log instead of
        // crashing unattributably in guest code. Absent manifest
        // / absent field (bare template, Mac route) proceeds to
        // the existing honest STOPs below.
        let prov = provenance()
        if let version = prov.dispatchFormatVersion,
           version != 2 {
            prepareCrashLog(provenanceLine: prov.line)
            unclaim()
            return "STOP: stale package: manifest "
                + "dispatch_format_version \(version) != 2 — "
                + "repackage with the current builder (Compile + "
                + "Package), do not re-sign this IPA. "
                + prov.line
        }

        guard exists(basefileURL), let dataDir = gameDataDir,
              let image = try? Data(contentsOf: basefileURL!),
              !image.isEmpty else {
            unclaim()
            return exists(dylibURL)
                ? "STOP: GameData/basefile.pe missing from bundle "
                    + "— repackage."
                : "bare-template STOP: no GameData/basefile.pe and "
                    + "no GuestCode.dylib — nothing to boot. "
                    + "No fake boot."
        }
        // Data-less IPA (dylib + basefile, no game files): refuse
        // here instead of crashing in guest code with nothing to
        // open. started stays false; repackage is the fix.
        if exists(dylibURL), !hasGameData {
            unclaim()
            return noGameDataStop
        }
        // $APPLEX360_GAME_DIR: read-only in the bundle (game:/
        // d:/CdRom0). Writable mounts (cache:/hdd:/usb:/update:/
        // Harddisk0) + game:\ overlay copies go to
        // $APPLEX360_SAVE_DIR = Documents/GameSave (+ overlay/).
        setenv("APPLEX360_GAME_DIR", dataDir.path, 1)
        if let saveDirURL {
            try? FileManager.default.createDirectory(
                at: saveDirURL.appendingPathComponent("overlay"),
                withIntermediateDirectories: true)
            setenv("APPLEX360_SAVE_DIR", saveDirURL.path, 1)
        }
        // Crash dump -> Documents/applex360-crash.log (Files),
        // header carries the provenance line. Must be set before
        // ax360rt_boot installs its handler.
        prepareCrashLog(provenanceLine: prov.line)

        if exists(dylibURL) {
            guard exists(importsURL), let imports = importsURL else {
                unclaim()
                return "STOP: GameData/imports.bin missing — "
                    + "builder must write it (guest/README.md "
                    + "format). No fake boot."
            }
            let dylibPath = dylibURL.path
            let importsPath = imports.path
            record("Booting guest via GuestCode.dylib (bring-up) — "
                   + "crash diag / loud stub is the expected first "
                   + "evidence. playable:false")
            Thread.detachNewThread {
                let code = image.withUnsafeBytes { raw -> Int32 in
                    guard let base = raw.baseAddress?
                        .assumingMemoryBound(to: UInt8.self)
                    else { return -8 }
                    return dylibPath.withCString { dylib in
                        importsPath.withCString { imports in
                            ax360rtBoot(base, UInt(image.count),
                                        dylib, imports)
                        }
                    }
                }
                if code == -9 || crashStatusLine != nil {
                    // Recovered crash: keep started=true so Play
                    // cannot retry into the poisoned process.
                    record(crashStatusLine
                           ?? "CRASH recovered: guest crash "
                           + "(boot code -9) — relaunch app to "
                           + "retry. Log: \(crashLogName) (Files). "
                           + "playable:false")
                } else if code == 0 {
                    record("Guest entry returned (boot code 0) — "
                           + "bring-up only, playable:false")
                } else {
                    lock.lock(); started = false; lock.unlock()
                    let detail = ax360rtLastError()
                        .map { String(cString: $0) } ?? ""
                    record("STOP: ax360rt_boot code \(code)"
                           + (detail.isEmpty ? "" : " — \(detail)"))
                }
            }
            return "Booting guest via GuestCode.dylib (bring-up) — "
                + "crash diag / loud stub is the expected first "
                + "evidence. playable:false"
        }

        if let macBoot = macBootSymbol {
            record("Booting Mac-linked guest (bring-up) — crash "
                   + "diag / loud stub is the expected first evidence.")
            Thread.detachNewThread {
                let code = image.withUnsafeBytes { raw -> Int32 in
                    guard let base = raw.baseAddress?
                        .assumingMemoryBound(to: UInt8.self)
                    else { return -8 }
                    return macBoot(base, image.count)
                }
                if code != 0 {
                    lock.lock(); started = false; lock.unlock()
                }
                record("Mac-route guest boot returned code \(code) "
                       + "— bring-up only, playable:false")
            }
            return "Booting Mac-linked guest (bring-up) — crash "
                + "diag / loud stub is the expected first evidence."
        }

        unclaim()
        return "runtime-no-code STOP: basefile.pe packaged but "
            + "Frameworks/GuestCode.dylib absent and no Mac-linked "
            + "applex360_boot — on-device linker has not run. "
            + "No fake boot."
    }
}

// SIGTRAP/BRK crash recovery: see ax360rt_runtime.c.
