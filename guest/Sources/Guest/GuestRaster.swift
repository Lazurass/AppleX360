import Foundation

/// Raster/fetch guest hooks: strong definitions of the weak hooks in
/// generated hle.c (applex360_shader_loaded / applex360_gpu_draw /
/// applex360_gpu_present). In the bare template nothing calls them;
/// packaged with lifted+runtime+hle objects (-all_load) they win at
/// link time over the weak log-only defaults.
///
/// Honest scope: shaders are translated to MSL and cached by hash,
/// draws are queued for MetalGuestView to encode only when both
/// pipelines compile, present stores the frontbuffer descriptor for
/// a linear BGRA8 upload (tiled frontbuffer/EDRAM resolve not
/// built). Skips are counted, never faked as rendered.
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
    var encodedDraws = 0
    var skippedDraws = 0
    var presentedFrames = 0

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
                      count: UInt64) {
        lock.lock()
        presentFB = fb; presentWidth = width
        presentHeight = height; presentCount = count
        lock.unlock()
    }

    func present() -> (fb: UInt32, width: UInt32, height: UInt32,
                       count: UInt64, base: UnsafeMutablePointer<UInt8>?) {
        lock.lock(); defer { lock.unlock() }
        return (presentFB, presentWidth, presentHeight,
                presentCount, guestBase)
    }

    var status: String {
        lock.lock(); defer { lock.unlock() }
        return "shaders \(shaders.count) encoded \(encodedDraws) "
            + "skipped \(skippedDraws) presented \(presentedFrames)"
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
                      _ psHash: UInt32) {
    let state = GuestRasterState.shared
    state.setBase(base)
    state.queueDraw(.init(prim: prim, indexCount: indexCount,
                          srcSel: srcSel, indexBase: indexBase,
                          indexSize: indexSize,
                          index32Bit: index32Bit != 0, endian: endian,
                          vsHash: vsHash, psHash: psHash))
}

@_cdecl("applex360_gpu_present")
func applex360GpuPresent(_ frontbuffer: UInt32, _ width: UInt32,
                         _ height: UInt32, _ swapCount: UInt64) {
    GuestRasterState.shared.storePresent(fb: frontbuffer, width: width,
                                         height: height,
                                         count: swapCount)
}
