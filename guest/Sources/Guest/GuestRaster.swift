import Foundation

/// Raster/fetch guest hooks: strong definitions of the weak hooks in
/// generated hle.c (applex360_shader_loaded / applex360_gpu_draw /
/// applex360_gpu_present / applex360_gpu_resolve). In the bare
/// template nothing calls them; packaged with lifted+runtime+hle
/// objects (-all_load) they win at link time over the weak log-only
/// defaults.
///
/// Honest scope: shaders are translated to MSL and cached by hash,
/// draws and resolves share ONE ordered queue (intra-frame order
/// preserved: a resolve copies the EDRAM target the preceding
/// draws rendered, then optionally clears it) for MetalGuestView
/// to encode/execute; draws carry fetch-constant + uniform +
/// 31-dword render-state snapshots (surface/color/depth info,
/// per-RT blend/depth/stencil control, cull, alpha test,
/// viewport/scissor — layout mirrors hle.c and
/// x360/fetch.py decode_render_state). Present stores the
/// frontbuffer descriptor (tiled frontbuffers are untiled; linear
/// assumed BGRA8). Skips are counted, never faked as rendered.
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
        var stateRegs: [UInt32]  // 31 dwords, see RenderState
        var state: RenderState? {
            RenderState.decode(stateRegs)
        }
    }

    /// Decoded RB_* render state for one draw (MRT0-3: a nonzero
    /// RB_COLOR_MASK nibble = that RT is written).
    struct RenderState {
        var surfacePitch: Int
        var msaa: Int
        var colorBases: [Int]
        var colorFormats: [Int]
        var depthBase: Int
        var depthFormat: Int
        var edramMode: Int
        var blendControls: [UInt32]  // per RT0-3
        var writeMasks: [UInt32]     // mask nibble per RT0-3
        var blendFactor: [Float]
        var depthControl: UInt32
        var stencilRef: UInt32
        var stencilReadMask: UInt32
        var stencilWriteMask: UInt32
        var alphaTestEnable: Bool
        var alphaFunc: UInt32
        var alphaRef: Float
        var cullFront: Bool
        var cullBack: Bool
        var frontFaceCW: Bool
        var vteCntl: UInt32
        var viewportScale: [Float]   // xyz effective
        var viewportOffset: [Float]  // xyz effective (+win offset)
        var windowOffset: (x: Int, y: Int)
        var scissorTL: (x: Int, y: Int)  // offset applied
        var scissorBR: (x: Int, y: Int)  // exclusive

        var samples: Int { [1, 2, 4, 4][msaa] }
        var depthOnly: Bool { edramMode == 5 }
        var depthEnable: Bool { depthControl & 2 != 0 }
        var depthWrite: Bool {
            depthEnable && depthControl & 4 != 0
        }
        var stencilEnable: Bool { depthControl & 1 != 0 }
        var activeColorTargets: [Int] {
            depthOnly ? [] : (0..<4).filter { writeMasks[$0] != 0 }
        }
        func blendEnable(rt: Int) -> Bool {
            let c = blendControls[rt]
            return !(c & 0x1F == 1 && (c >> 5) & 7 == 0
                     && (c >> 8) & 0x1F == 0
                     && (c >> 16) & 0x1F == 1
                     && (c >> 21) & 7 == 0
                     && (c >> 24) & 0x1F == 0)
        }
        var blendEnable: Bool { blendEnable(rt: 0) }
        /// Base format: gamma/view formats share the base surface.
        static func baseFormat(_ fmt: Int) -> Int {
            [1: 0, 10: 2, 12: 3][fmt] ?? fmt
        }
        func colorKey(rt: Int = 0, height: Int) -> String {
            "\(colorBases[rt])/"
                + "\(Self.baseFormat(colorFormats[rt]))/"
                + "\(surfacePitch)x\(height)/\(samples)"
        }
        func depthKey(height: Int) -> String {
            "\(depthBase)/\(surfacePitch)x\(height)/\(samples)"
        }

        var viewportXYEnabled: Bool { vteCntl & 0xF == 0xF }
        /// Metal viewport or nil when not expressible (VTE XY not
        /// all enabled, non-finite/zero, flipped X / non-flipped
        /// Y). Mirror of fetch.py host_viewport.
        func hostViewport()
            -> (x: Double, y: Double, w: Double, h: Double,
                znear: Double, zfar: Double)? {
            guard viewportXYEnabled else { return nil }
            let sx = Double(viewportScale[0])
            let sy = Double(viewportScale[1])
            let sz = Double(viewportScale[2])
            let ox = Double(viewportOffset[0])
            let oy = Double(viewportOffset[1])
            let oz = Double(viewportOffset[2])
            guard [sx, sy, sz, ox, oy, oz].allSatisfy({ $0.isFinite }),
                  sx > 0, sy < 0 else { return nil }
            return (ox - sx, oy + sy, 2 * sx, -2 * sy,
                    min(max(oz, 0), 1), min(max(oz + sz, 0), 1))
        }
        /// Window scissor clamped to target; empty = fully out.
        /// Screen scissor not captured (documented).
        func scissorRect(targetW: Int, targetH: Int)
            -> (x: Int, y: Int, w: Int, h: Int) {
            let x0 = min(max(scissorTL.x, 0), targetW)
            let y0 = min(max(scissorTL.y, 0), targetH)
            let x1 = min(max(scissorBR.x, x0), targetW)
            let y1 = min(max(scissorBR.y, y0), targetH)
            return (x0, y0, x1 - x0, y1 - y0)
        }

        static func decode(_ r: [UInt32]) -> RenderState? {
            guard r.count == 31 else { return nil }
            func s15(_ v: UInt32) -> Int {
                let x = Int(v & 0x7FFF)
                return x & 0x4000 != 0 ? x - 0x8000 : x
            }
            let vte = r[16]
            let scale: [Float] = (0..<3).map {
                vte >> UInt32(2 * $0) & 1 != 0
                    ? Float(bitPattern: r[17 + 2 * $0]) : 1
            }
            var offset: [Float] = (0..<3).map {
                vte >> UInt32(2 * $0 + 1) & 1 != 0
                    ? Float(bitPattern: r[18 + 2 * $0]) : 0
            }
            let winOff = (x: s15(r[24]), y: s15(r[24] >> 16))
            if r[23] >> 16 & 1 != 0 {
                offset[0] += Float(winOff.x)
                offset[1] += Float(winOff.y)
            }
            var tl = (x: Int(r[25] & 0x7FFF),
                      y: Int((r[25] >> 16) & 0x7FFF))
            var br = (x: Int(r[26] & 0x7FFF),
                      y: Int((r[26] >> 16) & 0x7FFF))
            if r[25] >> 31 == 0 {
                tl = (tl.x + winOff.x, tl.y + winOff.y)
                br = (br.x + winOff.x, br.y + winOff.y)
            }
            return RenderState(
                surfacePitch: Int(r[0] & 0x3FFF),
                msaa: Int((r[0] >> 16) & 3),
                colorBases: (1...4).map { Int(r[$0] & 0xFFF) },
                colorFormats: (1...4).map {
                    Int((r[$0] >> 16) & 0xF)
                },
                depthBase: Int(r[5] & 0xFFF),
                depthFormat: Int((r[5] >> 16) & 0xF),
                edramMode: Int(r[14] & 7),
                blendControls: [r[7], r[28], r[29], r[30]],
                writeMasks: (0..<4).map {
                    (r[8] >> UInt32(4 * $0)) & 0xF
                },
                blendFactor: (9...12).map {
                    Float(bitPattern: r[$0])
                },
                depthControl: r[6],
                stencilRef: r[13] & 0xFF,
                stencilReadMask: (r[13] >> 8) & 0xFF,
                stencilWriteMask: (r[13] >> 16) & 0xFF,
                alphaTestEnable: r[15] & 8 != 0,
                alphaFunc: r[15] & 7,
                alphaRef: Float(bitPattern: r[27]),
                cullFront: r[23] & 1 != 0, cullBack: r[23] & 2 != 0,
                frontFaceCW: r[23] & 4 != 0,
                vteCntl: vte, viewportScale: scale,
                viewportOffset: offset, windowOffset: winOff,
                scissorTL: tl, scissorBR: br)
        }
    }

    enum QueueItem {
        case draw(Draw)
        case resolve(Resolve)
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
        var clearsDepth: Bool { (copyControl >> 9) & 1 != 0 }
        var fromDepth: Bool { (copyControl & 7) == 4 }
        var srcSelect: Int { Int(copyControl & 7) }
        var surfacePitch: Int { Int(surfaceInfo & 0x3FFF) }
        var msaa: Int { Int((surfaceInfo >> 16) & 3) }
        var samples: Int { [1, 2, 4, 4][msaa] }
        var colorBase: Int { Int(colorInfo & 0xFFF) }
        var colorFormat: Int { Int((colorInfo >> 16) & 0xF) }
        var depthBase: Int { Int(depthInfo & 0xFFF) }
        var depthFormat: Int { Int((depthInfo >> 16) & 0xF) }
        /// RB_DEPTH_CLEAR: bits 8-31 depth, 0-7 stencil. D24FS8
        /// (format 1) is a 20e4 float (bias 15), else 24-bit
        /// unorm. Mirrors fetch.py depth_clear_value.
        var depthClearValue: (depth: Double, stencil: UInt32) {
            let raw = (depthClear >> 8) & 0xFFFFFF
            let stencil = depthClear & 0xFF
            if depthFormat == 1 {
                let exp = Int(raw >> 20)
                let mant = Double(raw & 0xFFFFF) / Double(1 << 20)
                if exp == 0 {
                    return (mant * pow(2.0, -14), stencil)
                }
                return ((1 + mant) * pow(2.0, Double(exp - 15)),
                        stencil)
            }
            return (Double(raw) / Double(0xFFFFFF), stencil)
        }
    }

    struct Shader {
        var msl: String  // default variant (VS, or PS RT0)
        var pixel: Bool
        var unsupported: [String]
        var words: [UInt32] = []  // for MRT variant retranslation
    }

    private let lock = NSLock()
    private(set) var guestBase: UnsafeMutablePointer<UInt8>?
    private(set) var shaders: [UInt32: Shader] = [:]
    private var shaderVariants: [String: String] = [:]
    private(set) var queue: [QueueItem] = []
    private(set) var presentFB: UInt32 = 0
    private(set) var presentWidth: UInt32 = 0
    private(set) var presentHeight: UInt32 = 0
    private(set) var presentCount: UInt64 = 0
    private(set) var presentTiled = false
    var encodedDraws = 0
    var skippedDraws = 0
    var presentedFrames = 0
    var uniformUploads = 0
    var textureUploads = 0
    var textureCacheHits = 0
    var textureUnsupported = 0
    var resolvesExecuted = 0
    var resolvesSkipped = 0
    var rtClears = 0
    var depthClears = 0
    var blendDraws = 0
    var depthDraws = 0
    var unsupportedState = 0
    var viewportDraws = 0
    var viewportUnsupported = 0
    var scissoredDraws = 0
    var mrtDraws = 0
    var culledDraws = 0
    var samplerApprox = 0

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

    /// MSL for a pixel shader writing exactly `colorTargets`
    /// (MRT mask); retranslated from stored microcode, cached.
    func pixelShaderMSL(hash: UInt32, colorTargets: Int) -> String? {
        if colorTargets == 1 { return shader(hash: hash)?.msl }
        let key = "\(hash)/\(colorTargets)"
        lock.lock()
        if let hit = shaderVariants[key] {
            lock.unlock(); return hit
        }
        let words = shaders[hash]?.words ?? []
        lock.unlock()
        guard !words.isEmpty else { return nil }
        let result = ShaderTranslator.translate(
            dwords: words, pixel: true, colorTargets: colorTargets)
        lock.lock(); shaderVariants[key] = result.msl; lock.unlock()
        return result.msl
    }

    func queueDraw(_ draw: Draw) {
        lock.lock()
        // Cap the queue: a runaway guest must not OOM the shell.
        if queue.count < 8192 { queue.append(.draw(draw)) }
        lock.unlock()
    }

    /// Drain draws+resolves in guest issue order.
    func drainQueue() -> [QueueItem] {
        lock.lock(); defer { lock.unlock() }
        let out = queue
        queue = []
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
        if queue.count < 8192 { queue.append(.resolve(resolve)) }
        lock.unlock()
    }

    var status: String {
        lock.lock(); defer { lock.unlock() }
        return "shaders \(shaders.count) encoded \(encodedDraws) "
            + "skipped \(skippedDraws) presented \(presentedFrames) "
            + "uniforms \(uniformUploads) "
            + "tex up \(textureUploads) hit \(textureCacheHits) "
            + "unsup \(textureUnsupported) resolve "
            + "\(resolvesExecuted)/\(resolvesSkipped) "
            + "rtClear \(rtClears) depthClear \(depthClears) "
            + "blend \(blendDraws) depth \(depthDraws) "
            + "badState \(unsupportedState) "
            + "vport \(viewportDraws)/\(viewportUnsupported) "
            + "scissorEmpty \(scissoredDraws) mrt \(mrtDraws) "
            + "culled \(culledDraws) sampApprox \(samplerApprox)"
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
                                    unsupported: result.unsupported,
                                    words: words))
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
                      _ constRegs: UnsafePointer<UInt32>,
                      _ stateRegs: UnsafePointer<UInt32>) {
    let state = GuestRasterState.shared
    state.setBase(base)
    // Copy the fetch-constant + uniform + render-state snapshots
    // now; the pointers are only valid during this call.
    let regs = (0..<192).map { fetchRegs[$0] }
    let consts = (0..<2088).map { constRegs[$0] }
    let stateSnapshot = (0..<31).map { stateRegs[$0] }
    state.queueDraw(.init(prim: prim, indexCount: indexCount,
                          srcSel: srcSel, indexBase: indexBase,
                          indexSize: indexSize,
                          index32Bit: index32Bit != 0, endian: endian,
                          vsHash: vsHash, psHash: psHash,
                          fetchRegs: regs, constRegs: consts,
                          stateRegs: stateSnapshot))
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
