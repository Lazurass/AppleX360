import Foundation

/// Raster/fetch guest hooks: strong definitions of the weak hooks in
/// generated hle.c (applex360_shader_loaded / applex360_gpu_draw /
/// applex360_gpu_present / applex360_gpu_resolve). In the bare
/// template nothing calls them; packaged with lifted+runtime+hle
/// objects (-all_load) they win at link time over the weak log-only
/// defaults.
///
/// Honest scope: shaders are translated to MSL and cached by hash,
/// draws are queued (with fetch-constant + uniform snapshots for
/// texture/uniform upload) for MetalGuestView to encode only when
/// both pipelines
/// compile, resolves are queued for execution into tiled guest
/// destinations, present stores the frontbuffer descriptor (tiled
/// frontbuffers are untiled; linear assumed BGRA8). Draw/resolve
/// queues are separate, so intra-frame ordering between them is
/// approximated (resolves first) — documented, skips counted,
/// never faked as rendered.
final class GuestRasterState {
    static let shared = GuestRasterState()

    struct Draw {
        var prim: UInt32
        var indexCount: UInt32
        var srcSel: UInt32  // 0 indexed, 2 auto, 3 inline
        var indexBase: UInt32
        var indexSize: UInt32
        var index32Bit: Bool
        var endian: UInt32
        var vsHash: UInt32
        var psHash: UInt32
        var fetchRegs: [UInt32]  // 192 dwords, window 0x4800
        // 2088 dwords: [0..<1024] VS ALU, [1024..<2048] PS ALU,
        // [2048..<2056] bools, [2056..<2088] loops.
        var constRegs: [UInt32]
    }

    struct Resolve {
        var copyControl: UInt32
        var destBase: UInt32
        var destPitch: UInt32
        var destInfo: UInt32
        var surfaceInfo: UInt32
        var colorInfo: UInt32
        var depthInfo: UInt32
        var colorClear: UInt32
        var depthClear: UInt32
        var width: Int { Int(destPitch & 0x3FFF) }
        var height: Int { Int((destPitch >> 16) & 0x3FFF) }
        var destFormat: UInt32 { (destInfo >> 7) & 0x3F }
        var copies: Bool { ((copyControl >> 20) & 3) != 3 }
        var clearsColor: Bool { (copyControl >> 8) & 1 != 0 }
        var fromDepth: Bool { (copyControl & 7) == 4 }
    }

    struct Shader {
        var msl: String
        var pixel: Bool
        var unsupported: [String]
    }

    private let lock = NSLock()
    private(set) var guestBase: UnsafeMutablePointer<UInt8>?
    private(set) var shaders: [UInt32: Shader] = [:]
    private(set) var draws: [Draw] = []
    private(set) var presentFB: UInt32 = 0
    private(set) var presentWidth: UInt32 = 0
    private(set) var presentHeight: UInt32 = 0
    private(set) var presentCount: UInt64 = 0
    private(set) var presentTiled = false
    private(set) var resolves: [Resolve] = []
    var encodedDraws = 0
    var skippedDraws = 0
    var presentedFrames = 0
    var uniformUploads = 0
    var textureUploads = 0
    var textureCacheHits = 0
    var textureUnsupported = 0
    var resolvesExecuted = 0
    var resolvesSkipped = 0

    func setBase(_ base: UnsafeMutablePointer<UInt8>) {
        lock.lock(); guestBase = base; lock.unlock()
    }

    func storeShader(hash: UInt32, shader: Shader) {
        lock.lock(); shaders[hash] = shader; lock.unlock()
    }

    func shader(hash: UInt32) -> Shader? {
        lock.lock(); defer { lock.unlock() }
        return shaders[hash]
    }

    func queueDraw(_ draw: Draw) {
        lock.lock()
        // Cap the queue: a runaway guest must not OOM the shell.
        if draws.count < 4096 { draws.append(draw) }
        lock.unlock()
    }

    func drainDraws() -> [Draw] {
        lock.lock(); defer { lock.unlock() }
        let out = draws
        draws = []
        return out
    }

    func storePresent(fb: UInt32, width: UInt32, height: UInt32,
                      count: UInt64, tiled: Bool) {
        lock.lock()
        presentFB = fb; presentWidth = width
        presentHeight = height; presentCount = count
        presentTiled = tiled
        lock.unlock()
    }

    func present() -> (fb: UInt32, width: UInt32, height: UInt32,
                       count: UInt64, tiled: Bool,
                       base: UnsafeMutablePointer<UInt8>?) {
        lock.lock(); defer { lock.unlock() }
        return (presentFB, presentWidth, presentHeight,
                presentCount, presentTiled, guestBase)
    }

    func queueResolve(_ resolve: Resolve) {
        lock.lock()
        if resolves.count < 1024 { resolves.append(resolve) }
        lock.unlock()
    }

    func drainResolves() -> [Resolve] {
        lock.lock(); defer { lock.unlock() }
        let out = resolves
        resolves = []
        return out
    }

    var status: String {
        lock.lock(); defer { lock.unlock() }
        return "shaders \(shaders.count) encoded \(encodedDraws) "
            + "skipped \(skippedDraws) presented \(presentedFrames) "
            + "uniforms \(uniformUploads) "
            + "tex up \(textureUploads) hit \(textureCacheHits) "
            + "unsup \(textureUnsupported) resolve "
            + "\(resolvesExecuted)/\(resolvesSkipped)"
    }
}

/// IM_LOAD hook: microcode lives in guest memory at addr (host-order
/// dwords after PPC_LOAD32 swap — read BE words and swap).
@_cdecl("applex360_shader_loaded")
func applex360ShaderLoaded(_ base: UnsafeMutablePointer<UInt8>,
                           _ type: UInt32, _ hash: UInt32,
                           _ addr: UInt32, _ dwords: UInt32) {
    let state = GuestRasterState.shared
    state.setBase(base)
    guard dwords > 0, dwords < 65536 else { return }
    var words: [UInt32] = []
    words.reserveCapacity(Int(dwords))
    for i in 0..<Int(dwords) {
        let p = base.advanced(by: Int(addr) + i * 4)
        let raw = UnsafeRawPointer(p).loadUnaligned(as: UInt32.self)
        words.append(UInt32(bigEndian: raw))
    }
    let result = ShaderTranslator.translate(dwords: words,
                                            pixel: type != 0)
    state.storeShader(hash: hash,
                      shader: .init(msl: result.msl, pixel: type != 0,
                                    unsupported: result.unsupported))
    print("[applex360] shader \(type != 0 ? "ps" : "vs") "
        + "hash=\(String(hash, radix: 16)) fetch=\(result.fetchCount) "
        + "unsupported=\(result.unsupported)")
}

@_cdecl("applex360_gpu_draw")
func applex360GpuDraw(_ base: UnsafeMutablePointer<UInt8>,
                      _ prim: UInt32, _ indexCount: UInt32,
                      _ srcSel: UInt32, _ indexBase: UInt32,
                      _ indexSize: UInt32, _ index32Bit: UInt32,
                      _ endian: UInt32, _ vsHash: UInt32,
                      _ psHash: UInt32,
                      _ fetchRegs: UnsafePointer<UInt32>,
                      _ constRegs: UnsafePointer<UInt32>) {
    let state = GuestRasterState.shared
    state.setBase(base)
    // Copy the fetch-constant + uniform snapshots now; the
    // pointers are only valid during this call.
    let regs = (0..<192).map { fetchRegs[$0] }
    let consts = (0..<2088).map { constRegs[$0] }
    state.queueDraw(.init(prim: prim, indexCount: indexCount,
                          srcSel: srcSel, indexBase: indexBase,
                          indexSize: indexSize,
                          index32Bit: index32Bit != 0, endian: endian,
                          vsHash: vsHash, psHash: psHash,
                          fetchRegs: regs, constRegs: consts))
}

@_cdecl("applex360_gpu_present")
func applex360GpuPresent(_ frontbuffer: UInt32, _ width: UInt32,
                         _ height: UInt32, _ swapCount: UInt64,
                         _ tiled: UInt32) {
    GuestRasterState.shared.storePresent(fb: frontbuffer, width: width,
                                         height: height,
                                         count: swapCount,
                                         tiled: tiled != 0)
}

@_cdecl("applex360_gpu_resolve")
func applex360GpuResolve(_ base: UnsafeMutablePointer<UInt8>,
                         _ copyControl: UInt32, _ destBase: UInt32,
                         _ destPitch: UInt32, _ destInfo: UInt32,
                         _ surfaceInfo: UInt32, _ colorInfo: UInt32,
                         _ depthInfo: UInt32, _ colorClear: UInt32,
                         _ depthClear: UInt32) {
    let state = GuestRasterState.shared
    state.setBase(base)
    state.queueResolve(.init(copyControl: copyControl,
                             destBase: destBase,
                             destPitch: destPitch,
                             destInfo: destInfo,
                             surfaceInfo: surfaceInfo,
                             colorInfo: colorInfo,
                             depthInfo: depthInfo,
                             colorClear: colorClear,
                             depthClear: depthClear))
}
