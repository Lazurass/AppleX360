import Foundation

/// Always-linked generic guest runtime (Runtime/ax360rt_*.c,
/// docs/LINK.md Build A). Boot dlopens Frameworks/GuestCode.dylib
/// (on-device linker output), loads GameData/basefile.pe +
/// GameData/imports.bin, and dispatches the guest entry on a
/// background thread. Loud HLE stubs / crash diag abort by design
/// — first-boot diag is the evidence, not a playable claim
/// (playable:false until a signed guest boots on device).
///
/// States, honestly distinguished:
///  - bare-template: no GameData/basefile.pe, no GuestCode.dylib
///  - runtime-no-code: basefile packaged, GuestCode.dylib absent
///    (linker has not run) — STOP, no fake boot
///  - code-present: dylib + basefile + imports.bin all packaged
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

    static var status: String {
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
        case (true, true):
            return "code-present: GuestCode.dylib + basefile.pe + "
                + "imports.bin packaged — boot is bring-up, loud "
                + "stubs abort, playable:false"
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
    /// and the [applex360] boot log lines.
    static func start() -> String {
        lock.lock()
        if started {
            let result = lastResult
            lock.unlock()
            return result ?? "Guest boot already started — see "
                + "[applex360] boot log / crash diag."
        }
        lock.unlock()

        guard exists(basefileURL), let dataDir = gameDataDir,
              let image = try? Data(contentsOf: basefileURL!),
              !image.isEmpty else {
            return exists(dylibURL)
                ? "STOP: GameData/basefile.pe missing from bundle "
                    + "— repackage."
                : "bare-template STOP: no GameData/basefile.pe and "
                    + "no GuestCode.dylib — nothing to boot. "
                    + "No fake boot."
        }
        // $APPLEX360_GAME_DIR: read-only in the bundle; HLE writes
        // there fail loudly until a Documents copy lands.
        setenv("APPLEX360_GAME_DIR", dataDir.path, 1)

        if exists(dylibURL) {
            guard exists(importsURL), let imports = importsURL else {
                return "STOP: GameData/imports.bin missing — "
                    + "builder must write it (guest/README.md "
                    + "format). No fake boot."
            }
            let dylibPath = dylibURL.path
            let importsPath = imports.path
            lock.lock(); started = true; lock.unlock()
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
                if code == 0 {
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
            lock.lock(); started = true; lock.unlock()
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

        return "runtime-no-code STOP: basefile.pe packaged but "
            + "Frameworks/GuestCode.dylib absent and no Mac-linked "
            + "applex360_boot — on-device linker has not run. "
            + "No fake boot."
    }
}
