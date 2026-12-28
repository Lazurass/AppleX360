import Foundation

/// Bridge to the compiled lifted code, when the package stage has
/// linked it in. Resolved with dlsym so the bare shell template
/// still builds/runs without objects — and says so, instead of
/// faking a boot. When objects ARE linked, boot loads
/// GameData/basefile.pe from the app bundle, points
/// $APPLEX360_GAME_DIR at GameData (read-only in the bundle; HLE
/// writes there will fail loudly until a Documents copy lands),
/// and calls applex360_boot on a background thread. Loud HLE/kernel
/// stubs abort by design — first-boot crash diag is the evidence,
/// not a playable claim.
enum GuestBoot {
    private typealias BootFn = @convention(c) (
        UnsafePointer<UInt8>, Int) -> Int32

    static var isLinked: Bool { bootSymbol() != nil }

    static var status: String {
        isLinked
            ? "Compiled guest linked — boot is bring-up, loud stubs abort"
            : "Metal raster/fetch shell — compiled guest not linked yet"
    }

    private static func bootSymbol() -> BootFn? {
        // RTLD_DEFAULT == nil handle on Darwin.
        guard let sym = dlsym(nil, "applex360_boot") else { return nil }
        return unsafeBitCast(sym, to: BootFn.self)
    }

    /// Returns a status line; boot itself runs detached because the
    /// guest entry never returns on success.
    static func start() -> String {
        guard let boot = bootSymbol() else {
            return "STOP: applex360_boot not linked — package stage "
                + "has not run on this build. No fake boot."
        }
        guard let dataDir = Bundle.main.resourceURL?
            .appendingPathComponent("GameData"),
              let image = try? Data(contentsOf:
                dataDir.appendingPathComponent("basefile.pe")),
              !image.isEmpty else {
            return "STOP: GameData/basefile.pe missing from bundle — "
                + "repackage with tools/package_guest_ipa.sh."
        }
        setenv("APPLEX360_GAME_DIR", dataDir.path, 1)
        Thread.detachNewThread {
            image.withUnsafeBytes { raw in
                guard let base = raw.baseAddress?
                    .assumingMemoryBound(to: UInt8.self) else { return }
                _ = boot(base, image.count)
            }
        }
        return "Booting guest (bring-up) — crash diag / loud stub "
            + "is the expected first evidence."
    }
}
