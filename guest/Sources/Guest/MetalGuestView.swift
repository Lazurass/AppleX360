import MetalKit
import SwiftUI

/// Metal guest view: EDRAM render target + blend/depth state +
/// frontbuffer present + texture/uniform upload + resolve.
///
/// Honest scope: queued draws render into a cached host EDRAM
/// color target keyed by (RB_COLOR_INFO base tiles, base format,
/// RB_SURFACE_INFO pitch, MSAA) with a cached depth-stencil
/// target keyed by (RB_DEPTH_INFO base, pitch, MSAA). MRT0-3:
/// every RT with a nonzero RB_COLOR_MASK nibble gets its own
/// cached target + pipeline attachment (shader retranslated as
/// an MRT variant writing exactly those [[color(n)]] outputs);
/// depth-only draws attach RT0 with write mask 0.
/// Pipeline state carries per-RT RB_BLENDCONTROL0-3 blend
/// equations + RB_COLOR_MASK nibble write masks;
/// depth-stencil state carries RB_DEPTHCONTROL test/write/func
/// + stencil faces and RB_STENCILREFMASK ref/masks. Unknown
/// blend factor/op or color format = draw skipped + counted.
/// Draws and resolves execute in guest issue order (one queue):
/// a resolve copies the matching EDRAM target's resolved texture
/// into the tiled guest dest (8_8_8_8 dest only, source must be
/// an 8_8_8_8-family target; other formats counted skipped),
/// then clears color/depth in the target when the copy-control
/// clear bits say so; clear-only resolves fill the dest and
/// clear the target. Depth-source resolves are counted skipped.
/// RT height is not in the RB registers: max(present height,
/// window-scissor bottom, viewport bottom), else 720 — a resolve
/// dest taller than every matching target is counted skipped,
/// never padded with invented pixels. EDRAM tile aliasing across
/// pitch/MSAA views of the same tiles is not modelled (keys
/// include pitch + samples). Viewport (PA_CL_VPORT_*/VTE) and
/// window scissor (PA_SC_WINDOW_*) are applied per draw;
/// inexpressible viewports and empty scissors skip + count,
/// unset (all-zero) registers fall back to full target counted.
/// Screen scissor is not captured yet. Cull (PA_SU_SC_MODE_CNTL
/// front/back/FACE) and alpha test (RB_COLORCONTROL func +
/// RB_ALPHA_REF, discard in the pixel shader) are applied;
/// cull-both polygonal draws are skipped + counted (exact: no
/// rasterization). Textures upload authored mip chains and cube
/// faces (GuestTexture) with a per-fetch-constant sampler array
/// (clamp/filters/aniso/LOD clamps/border from the fetch
/// constant; halfway + mirror-border clamp and LOD bias have
/// no Metal sampler equivalent = counted approximations).
/// tfetch-instruction filter overrides are not decoded.
/// Present untiles a tiled frontbuffer or uploads linear
/// BGRA8 (documented assumption); with no frontbuffer yet the
/// last EDRAM target is blitted so real draws are visible.
struct MetalGuestView: UIViewRepresentable {
    let settings: GameSettings

    func makeCoordinator() -> Coordinator { Coordinator() }

    func makeUIView(context: Context) -> MTKView {
        let view = MTKView()
        view.device = MTLCreateSystemDefaultDevice()
        view.delegate = context.coordinator
        view.clearColor = MTLClearColor(red: 0.02, green: 0.05,
                                        blue: 0.02, alpha: 1)
        view.colorPixelFormat = .bgra8Unorm
        view.framebufferOnly = false  // blit destination
        apply(to: view)
        return view
    }

    func updateUIView(_ view: MTKView, context: Context) {
        apply(to: view)
    }

    private func apply(to view: MTKView) {
        view.preferredFramesPerSecond = settings.fpsCap
        view.sampleCount = 1
        if view.bounds.width > 0 {
            let scale = CGFloat(settings.resolutionScale)
            view.drawableSize = CGSize(
                width: view.bounds.width * scale,
                height: view.bounds.height * scale)
        }
    }

    final class Coordinator: NSObject, MTKViewDelegate {
        private var queue: MTLCommandQueue?
        private var frontbuffer: MTLTexture?
        private var frontbufferSize = (0, 0)
        private var lastPresentCount: UInt64 = 0
        private var pipelines: [String: MTLRenderPipelineState] = [:]
        private var failedPipelines: Set<String> = []
        private var depthStates: [UInt64: MTLDepthStencilState] = [:]
        private var guestBuffer: MTLBuffer?
        private var guestBufferTried = false
        private var placeholder: MTLTexture?
        private var placeholderCube: MTLTexture?
        private var samplerCache: [String: MTLSamplerState] = [:]
        private var defaultSampler: MTLSamplerState?
        private var textureCache: [String: MTLTexture] = [:]
        private(set) var framesPresented = 0

        /// Host EDRAM color surface. `color` may be multisample;
        /// `resolved` is the single-sample texture resolves and
        /// present read (same texture when samples == 1).
        private struct ColorTarget {
            var color: MTLTexture
            var resolved: MTLTexture
            var width: Int
            var height: Int
            var samples: Int
            var format: MTLPixelFormat
            var guestFormat: Int
        }
        private var colorTargets: [String: ColorTarget] = [:]
        private var depthTargets: [String: MTLTexture] = [:]
        private var lastColorKey: String?

        func mtkView(_ view: MTKView, drawableSizeWillChange size: CGSize) {}

        private func primType(_ prim: UInt32) -> MTLPrimitiveType? {
            switch prim {
            case 1: return .point
            case 2: return .line
            case 3, 12: return .lineStrip
            case 4, 8, 13: return .triangle
            case 5: return .triangleStrip  // fan approx, documented
            case 6, 14: return .triangleStrip
            default: return nil
            }
        }

        // MARK: blend / depth state decode (mirrors fetch.py)

        private func blendFactor(_ code: UInt32,
                                 alpha: Bool) -> MTLBlendFactor? {
            switch code {
            case 0: return .zero
            case 1: return .one
            case 4: return alpha ? .sourceAlpha : .sourceColor
            case 5: return alpha ? .oneMinusSourceAlpha
                                 : .oneMinusSourceColor
            case 6: return .sourceAlpha
            case 7: return .oneMinusSourceAlpha
            case 8: return alpha ? .destinationAlpha
                                 : .destinationColor
            case 9: return alpha ? .oneMinusDestinationAlpha
                                 : .oneMinusDestinationColor
            case 10: return .destinationAlpha
            case 11: return .oneMinusDestinationAlpha
            case 12: return .blendColor
            case 13: return .oneMinusBlendColor
            case 14: return .blendAlpha
            case 15: return .oneMinusBlendAlpha
            case 16: return alpha ? .one : .sourceAlphaSaturated
            default: return nil
            }
        }

        private func blendOp(_ code: UInt32)
            -> MTLBlendOperation? {
            switch code {
            case 0: return .add
            case 1: return .subtract
            case 2: return .min
            case 3: return .max
            case 4: return .reverseSubtract
            default: return nil
            }
        }

        private func compareFunc(_ code: UInt32)
            -> MTLCompareFunction {
            [.never, .less, .equal, .lessEqual, .greater,
             .notEqual, .greaterEqual, .always][Int(code & 7)]
        }

        private func stencilOp(_ code: UInt32)
            -> MTLStencilOperation {
            [.keep, .zero, .replace, .incrementClamp,
             .decrementClamp, .invert, .incrementWrap,
             .decrementWrap][Int(code & 7)]
        }

        private func depthState(
            device: MTLDevice,
            state: GuestRasterState.RenderState
        ) -> MTLDepthStencilState? {
            let key = UInt64(state.depthControl)
                | UInt64(state.stencilRef) << 32
                | UInt64(state.stencilReadMask) << 40
                | UInt64(state.stencilWriteMask) << 48
            if let cached = depthStates[key] { return cached }
            let desc = MTLDepthStencilDescriptor()
            if state.depthEnable {
                desc.depthCompareFunction = compareFunc(
                    (state.depthControl >> 4) & 7)
                desc.isDepthWriteEnabled = state.depthWrite
            } else {
                desc.depthCompareFunction = .always
                desc.isDepthWriteEnabled = false
            }
            if state.stencilEnable {
                func face(_ word: UInt32) -> MTLStencilDescriptor {
                    let f = MTLStencilDescriptor()
                    f.stencilCompareFunction = compareFunc(word & 7)
                    f.stencilFailureOperation = stencilOp(
                        (word >> 3) & 7)
                    f.depthStencilPassOperation = stencilOp(
                        (word >> 6) & 7)
                    f.depthFailureOperation = stencilOp(
                        (word >> 9) & 7)
                    f.readMask = state.stencilReadMask
                    f.writeMask = state.stencilWriteMask
                    return f
                }
                desc.frontFaceStencil = face(
                    state.depthControl >> 8)
                desc.backFaceStencil = state.depthControl & 0x80 != 0
                    ? face(state.depthControl >> 20)
                    : desc.frontFaceStencil
            }
            let made = device.makeDepthStencilState(
                descriptor: desc)
            if let made { depthStates[key] = made }
            return made
        }

        private func hostFormat(_ guestFormat: Int)
            -> MTLPixelFormat? {
            switch guestFormat {
            case 0, 1: return .bgra8Unorm  // matches drawable;
            // resolve readback swaps R/B to guest red-low
            case 2, 10: return .rgb10a2Unorm
            case 3, 12, 7: return .rgba16Float
            case 4: return .rg16Unorm
            case 5: return .rgba16Unorm
            case 6: return .rg16Float
            case 14: return .r32Float
            case 15: return .rg32Float
            default: return nil
            }
        }

        private func pipeline(
            device: MTLDevice, vsHash: UInt32, psHash: UInt32,
            state: GuestRasterState.RenderState,
            formats: [Int: MTLPixelFormat], active: [Int]
        ) -> MTLRenderPipelineState? {
            let mask = active.reduce(0) { $0 | (1 << $1) }
            let key = "\(vsHash)/\(psHash)/\(mask)/"
                + active.map {
                    "\(formats[$0]?.rawValue ?? 0)/"
                        + "\(state.blendControls[$0])/"
                        + "\(state.writeMasks[$0])"
                }.joined(separator: ",")
                + "/\(state.samples)"
            if let p = pipelines[key] { return p }
            if failedPipelines.contains(key) { return nil }
            let raster = GuestRasterState.shared
            // MRT variant writes exactly the active [[color(n)]];
            // RT0-only / depth-only keep the plain float4 shader.
            let psMSL = raster.pixelShaderMSL(
                hash: psHash, colorTargets: mask == 0 ? 1 : mask)
            guard let vs = raster.shader(hash: vsHash),
                  let psMSL,
                  let vsLib = try? device.makeLibrary(
                      source: vs.msl, options: nil),
                  let psLib = try? device.makeLibrary(
                      source: psMSL, options: nil),
                  let vfn = vsLib.makeFunction(name: "xenos_vs"),
                  let pfn = psLib.makeFunction(name: "xenos_ps")
            else {
                failedPipelines.insert(key)
                return nil
            }
            let desc = MTLRenderPipelineDescriptor()
            desc.vertexFunction = vfn
            desc.fragmentFunction = pfn
            desc.rasterSampleCount = state.samples
            desc.depthAttachmentPixelFormat = .depth32Float_stencil8
            desc.stencilAttachmentPixelFormat =
                .depth32Float_stencil8
            for rt in active.isEmpty ? [0] : active {
                guard let format = formats[rt] else {
                    failedPipelines.insert(key)
                    return nil
                }
                let att = desc.colorAttachments[rt]!
                att.pixelFormat = format
                let m = active.isEmpty ? 0 : state.writeMasks[rt]
                var writeMask: MTLColorWriteMask = []
                if m & 1 != 0 { writeMask.insert(.red) }
                if m & 2 != 0 { writeMask.insert(.green) }
                if m & 4 != 0 { writeMask.insert(.blue) }
                if m & 8 != 0 { writeMask.insert(.alpha) }
                att.writeMask = writeMask
                if !active.isEmpty && state.blendEnable(rt: rt) {
                    let c = state.blendControls[rt]
                    guard let src = blendFactor(c & 0x1F,
                                                alpha: false),
                          let op = blendOp((c >> 5) & 7),
                          let dst = blendFactor((c >> 8) & 0x1F,
                                                alpha: false),
                          let srcA = blendFactor((c >> 16) & 0x1F,
                                                 alpha: true),
                          let opA = blendOp((c >> 21) & 7),
                          let dstA = blendFactor((c >> 24) & 0x1F,
                                                 alpha: true)
                    else {
                        // Unknown factor/op in an active RT:
                        // counted, never blended wrong.
                        failedPipelines.insert(key)
                        raster.unsupportedState += 1
                        return nil
                    }
                    att.isBlendingEnabled = true
                    att.sourceRGBBlendFactor = src
                    att.rgbBlendOperation = op
                    att.destinationRGBBlendFactor = dst
                    att.sourceAlphaBlendFactor = srcA
                    att.alphaBlendOperation = opA
                    att.destinationAlphaBlendFactor = dstA
                }
            }
            guard let p = try? device.makeRenderPipelineState(
                descriptor: desc) else {
                failedPipelines.insert(key)
                return nil
            }
            pipelines[key] = p
            return p
        }

        // MARK: EDRAM targets

        private func targetHeight(
            state: GuestRasterState.RenderState? = nil,
            presentHeight: UInt32) -> Int {
            var height = presentHeight > 0
                ? Int(presentHeight) : 0
            if let state {
                height = max(height, state.scissorBR.y)
                if let vp = state.hostViewport() {
                    height = max(height, Int(vp.y + vp.h))
                }
            }
            return height > 0 ? min(height, 8192) : 720
        }

        private func colorTarget(
            device: MTLDevice,
            state: GuestRasterState.RenderState, rt: Int = 0,
            presentHeight: UInt32
        ) -> (key: String, target: ColorTarget)? {
            let height = targetHeight(state: state,
                                      presentHeight: presentHeight)
            let width = state.surfacePitch
            guard width > 0, width <= 8192,
                  let format = hostFormat(state.colorFormats[rt])
            else { return nil }
            let key = state.colorKey(rt: rt, height: height)
            if let cached = colorTargets[key] {
                return (key, cached)
            }
            let td = MTLTextureDescriptor.texture2DDescriptor(
                pixelFormat: format, width: width, height: height,
                mipmapped: false)
            td.usage = [.renderTarget, .shaderRead]
            td.storageMode = .shared
            let resolved: MTLTexture
            let color: MTLTexture
            if state.samples > 1 {
                td.textureType = .type2DMultisample
                td.sampleCount = state.samples
                td.storageMode = .private  // MSAA tile memory
                guard let msaa = device.makeTexture(descriptor: td)
                else { return nil }
                let rd = MTLTextureDescriptor.texture2DDescriptor(
                    pixelFormat: format, width: width,
                    height: height, mipmapped: false)
                rd.usage = [.renderTarget, .shaderRead]
                rd.storageMode = .shared
                guard let single = device.makeTexture(
                    descriptor: rd) else { return nil }
                color = msaa
                resolved = single
            } else {
                guard let single = device.makeTexture(
                    descriptor: td) else { return nil }
                color = single
                resolved = single
            }
            if colorTargets.count > 32 {
                colorTargets.removeAll()  // bounded, recreated
            }
            let target = ColorTarget(
                color: color, resolved: resolved, width: width,
                height: height, samples: state.samples,
                format: format,
                guestFormat: state.colorFormats[rt])
            colorTargets[key] = target
            return (key, target)
        }

        private func depthTarget(
            device: MTLDevice,
            state: GuestRasterState.RenderState,
            width: Int, height: Int
        ) -> MTLTexture? {
            let key = state.depthKey(height: height)
            if let cached = depthTargets[key] { return cached }
            let td = MTLTextureDescriptor.texture2DDescriptor(
                pixelFormat: .depth32Float_stencil8,
                width: width, height: height, mipmapped: false)
            td.usage = [.renderTarget]
            td.storageMode = .private
            if state.samples > 1 {
                td.textureType = .type2DMultisample
                td.sampleCount = state.samples
            }
            guard let tex = device.makeTexture(descriptor: td)
            else { return nil }
            if depthTargets.count > 32 {
                depthTargets.removeAll()
            }
            depthTargets[key] = tex
            return tex
        }

        private func guestMemBuffer(
            device: MTLDevice,
            base: UnsafeMutablePointer<UInt8>) -> MTLBuffer? {
            if guestBufferTried { return guestBuffer }
            guestBufferTried = true
            // Wrap guest physical memory (identity model) so vfetch
            // reads real vertex data. 512 MiB window; failure is
            // counted as skipped draws, never faked.
            let length = 512 * 1024 * 1024
            guestBuffer = device.makeBuffer(
                bytesNoCopy: UnsafeMutableRawPointer(base),
                length: length, options: .storageModeShared,
                deallocator: nil)
            return guestBuffer
        }

        /// Per-fetch-constant sampler. Halfway / mirror-border
        /// clamp and LOD bias have no Metal sampler equivalent:
        /// closest mode + approximation counted once per distinct
        /// sampler state created (mirrors
        /// fetch.py sampler_state unsupported list).
        private func samplerState(
            device: MTLDevice, fetch: GuestTexture.Fetch
        ) -> MTLSamplerState? {
            let key = "\(fetch.clampModes)/\(fetch.magFilter)/"
                + "\(fetch.minFilter)/\(fetch.mipFilter)/"
                + "\(fetch.aniso)/\(fetch.mipMin)/"
                + "\(fetch.mipMax)/\(fetch.borderColor)"
            if let hit = samplerCache[key] { return hit }
            let raster = GuestRasterState.shared
            let desc = MTLSamplerDescriptor()
            func address(_ mode: UInt32) -> MTLSamplerAddressMode {
                switch mode {
                case 0: return .repeat
                case 1: return .mirrorRepeat
                case 2: return .clampToEdge
                case 3: return .mirrorClampToEdge
                case 4:
                    raster.samplerApprox += 1
                    return .clampToEdge  // halfway: no equivalent
                case 5:
                    raster.samplerApprox += 1
                    return .mirrorClampToEdge
                case 6: return .clampToBorderColor
                default:
                    raster.samplerApprox += 1
                    return .mirrorClampToEdge  // mirror-to-border
                }
            }
            desc.sAddressMode = address(fetch.clampModes[0])
            desc.tAddressMode = address(fetch.clampModes[1])
            desc.rAddressMode = address(fetch.clampModes[2])
            func filter(_ code: UInt32) -> MTLSamplerMinMagFilter {
                switch code {
                case 0: return .nearest
                case 1: return .linear
                default:
                    raster.samplerApprox += 1
                    return .linear  // baseMap/useFetchConst in const
                }
            }
            desc.magFilter = filter(fetch.magFilter)
            desc.minFilter = filter(fetch.minFilter)
            switch fetch.mipFilter {
            case 0: desc.mipFilter = .nearest
            case 1: desc.mipFilter = .linear
            case 2: desc.mipFilter = .notMipmapped  // baseMap
            default:
                raster.samplerApprox += 1
                desc.mipFilter = .linear
            }
            switch fetch.aniso {
            case 0, 1: desc.maxAnisotropy = 1
            case 2: desc.maxAnisotropy = 2
            case 3: desc.maxAnisotropy = 4
            case 4: desc.maxAnisotropy = 8
            case 5: desc.maxAnisotropy = 16
            default:
                raster.samplerApprox += 1
                desc.maxAnisotropy = 1
            }
            desc.lodMinClamp = Float(fetch.mipMin)
            desc.lodMaxClamp = fetch.mipFilter == 2
                ? Float(fetch.mipMin)
                : Float(max(fetch.mipMax, fetch.mipMin))
            switch fetch.borderColor {
            case 0: desc.borderColor = .opaqueBlack
            case 1: desc.borderColor = .opaqueWhite
            default:
                raster.samplerApprox += 1
                desc.borderColor = .opaqueBlack  // YCbCr variants
            }
            if fetch.lodBias != 0 {
                // No sampler LOD bias in Metal (per-sample only).
                raster.samplerApprox += 1
            }
            let made = device.makeSamplerState(descriptor: desc)
            if let made { samplerCache[key] = made }
            return made
        }

        /// Upload (or reuse) textures for one draw's fetch-constant
        /// snapshot: authored mip chains + cube faces. Returns
        /// (32 2D textures for tex[], 32 cube textures for
        /// tex_cube[], 32 samplers for samp[]); unsupported slots
        /// get placeholders and are counted. Cache key includes
        /// content hash over all faces/levels, so guest writes
        /// re-upload.
        private func textures(
            device: MTLDevice,
            base: UnsafeMutablePointer<UInt8>,
            fetchRegs: [UInt32])
            -> (tex2d: [MTLTexture], cube: [MTLTexture],
                samplers: [MTLSamplerState]) {
            let state = GuestRasterState.shared
            var out2d: [MTLTexture] = []
            var outCube: [MTLTexture] = []
            var outSamplers: [MTLSamplerState] = []
            func placeholders() {
                if let placeholder { out2d.append(placeholder) }
                if let placeholderCube {
                    outCube.append(placeholderCube)
                }
            }
            for slot in 0..<32 {
                let d = Array(fetchRegs[(slot * 6)..<(slot * 6 + 6)])
                guard let fetch = GuestTexture.decodeFetch(d),
                      fetch.valid else {
                    placeholders()
                    if let defaultSampler {
                        outSamplers.append(defaultSampler)
                    }
                    continue
                }
                if let samp = samplerState(device: device,
                                           fetch: fetch)
                    ?? defaultSampler {
                    outSamplers.append(samp)
                }
                guard let hash = GuestTexture.sourceHash(
                        base: base, fetch: fetch) else {
                    state.textureUnsupported += 1
                    placeholders()
                    continue
                }
                let key = "\(fetch.baseAddress)-\(fetch.mipAddress)-"
                    + "\(fetch.width)x\(fetch.height)-"
                    + "\(fetch.format)-\(fetch.tiled)-"
                    + "\(fetch.endian)-\(fetch.pitchTexels)-"
                    + "\(fetch.swizzle)-\(fetch.dimension)-"
                    + "\(fetch.packedMips)-"
                    + "\(GuestTexture.effectiveMipMax(fetch))-\(hash)"
                let isCube = fetch.dimension == 3
                if let cached = textureCache[key] {
                    state.textureCacheHits += 1
                    if isCube {
                        if let placeholder { out2d.append(placeholder) }
                        outCube.append(cached)
                    } else {
                        out2d.append(cached)
                        if let placeholderCube {
                            outCube.append(placeholderCube)
                        }
                    }
                    continue
                }
                guard let faces = GuestTexture.decodeAllLevels(
                        base: base, fetch: fetch),
                      let base0 = faces.first?.first else {
                    state.textureUnsupported += 1
                    placeholders()
                    continue
                }
                let levels = faces[0].count
                let td = MTLTextureDescriptor.texture2DDescriptor(
                    pixelFormat: .rgba8Unorm, width: base0.width,
                    height: base0.height, mipmapped: levels > 1)
                td.mipmapLevelCount = levels
                if isCube {
                    td.textureType = .typeCube
                    td.arrayLength = 6
                }
                td.usage = [.shaderRead]
                guard let tex = device.makeTexture(descriptor: td)
                else {
                    state.textureUnsupported += 1
                    placeholders()
                    continue
                }
                for (face, levelImages) in faces.enumerated() {
                    for (level, img) in levelImages.enumerated() {
                        img.rgba.withUnsafeBytes { buf in
                            if let ptr = buf.baseAddress {
                                tex.replace(
                                    region: MTLRegionMake2D(
                                        0, 0, img.width, img.height),
                                    mipmapLevel: level, slice: face,
                                    withBytes: ptr,
                                    bytesPerRow: img.width * 4,
                                    bytesPerImage: img.rgba.count)
                            }
                        }
                    }
                }
                if textureCache.count > 512 {
                    textureCache.removeAll()  // bounded, re-upload
                }
                textureCache[key] = tex
                state.textureUploads += 1
                if isCube {
                    if let placeholder { out2d.append(placeholder) }
                    outCube.append(tex)
                } else {
                    out2d.append(tex)
                    if let placeholderCube {
                        outCube.append(placeholderCube)
                    }
                }
            }
            return (out2d, outCube, outSamplers)
        }

        /// Pack one stage's XenosUniforms from a draw snapshot.
        private static func fillUniforms(
            _ buffer: MTLBuffer,
            draw: GuestRasterState.Draw, pixel: Bool
        ) {
            let dst = buffer.contents()
            let aluBase = pixel ? 1024 : 0
            draw.constRegs.withUnsafeBufferPointer { src in
                guard let base = src.baseAddress else { return }
                dst.copyMemory(from: base + aluBase,
                               byteCount: 1024 * 4)
                dst.advanced(by: 256 * 16).copyMemory(
                    from: base + 2048, byteCount: 8 * 4)
                dst.advanced(by: (256 + 2) * 16).copyMemory(
                    from: base + 2056, byteCount: 32 * 4)
            }
            draw.fetchRegs.withUnsafeBufferPointer { src in
                guard let base = src.baseAddress else { return }
                dst.advanced(by: (256 + 2 + 8) * 16).copyMemory(
                    from: base, byteCount: 192 * 4)
            }
            // Alpha test tail: ref/func/enable/pad (5040 bytes).
            let tail = dst.advanced(by: (256 + 2 + 8 + 48) * 16)
            let st = draw.state
            tail.storeBytes(of: st?.alphaRef ?? 0, as: Float.self)
            tail.advanced(by: 4).storeBytes(
                of: st?.alphaFunc ?? 7, as: UInt32.self)
            tail.advanced(by: 8).storeBytes(
                of: (st?.alphaTestEnable ?? false)
                    ? UInt32(1) : UInt32(0), as: UInt32.self)
            tail.advanced(by: 12).storeBytes(of: UInt32(0),
                                             as: UInt32.self)
        }

        // MARK: ordered queue execution

        /// Execute draws+resolves in guest order. Draws encode
        /// into EDRAM targets; a resolve flushes (commit + wait)
        /// so its CPU readback sees the draws before it, copies
        /// the target out, then clears as the guest asked.
        private func executeQueue(
            device: MTLDevice,
            base: UnsafeMutablePointer<UInt8>?,
            presentHeight: UInt32) {
            let state = GuestRasterState.shared
            let items = state.drainQueue()
            if items.isEmpty { return }
            guard let base,
                  let mem = guestMemBuffer(device: device, base: base)
            else {
                for item in items {
                    switch item {
                    case .draw: state.skippedDraws += 1
                    case .resolve: state.resolvesSkipped += 1
                    }
                }
                return
            }
            if placeholder == nil {
                let td = MTLTextureDescriptor.texture2DDescriptor(
                    pixelFormat: .bgra8Unorm, width: 1, height: 1,
                    mipmapped: false)
                placeholder = device.makeTexture(descriptor: td)
                let cd = MTLTextureDescriptor.texture2DDescriptor(
                    pixelFormat: .bgra8Unorm, width: 1, height: 1,
                    mipmapped: false)
                cd.textureType = .typeCube
                cd.arrayLength = 6
                placeholderCube = device.makeTexture(descriptor: cd)
                let sd = MTLSamplerDescriptor()
                sd.minFilter = .linear
                sd.magFilter = .linear
                sd.mipFilter = .linear
                defaultSampler = device.makeSamplerState(
                    descriptor: sd)
            }
            var buffer: MTLCommandBuffer?
            var encoder: MTLRenderCommandEncoder?
            var encoderKey: String?

            func flush(wait: Bool) {
                encoder?.endEncoding()
                encoder = nil
                encoderKey = nil
                if let buffer {
                    buffer.commit()
                    if wait { buffer.waitUntilCompleted() }
                }
                buffer = nil
            }
            func commandBuffer() -> MTLCommandBuffer? {
                if buffer == nil {
                    buffer = queue?.makeCommandBuffer()
                }
                return buffer
            }

            for item in items {
                switch item {
                case .draw(let draw):
                    guard let renderState = draw.state,
                          renderState.edramMode == 0
                            || renderState.edramMode == 4
                            || renderState.edramMode == 5,
                          let prim = primType(draw.prim),
                          draw.indexCount > 0,
                          draw.constRegs.count == 2088,
                          draw.fetchRegs.count == 192
                    else {
                        state.skippedDraws += 1
                        continue
                    }
                    let polygonal = [4, 5, 6, 8, 13, 14]
                        .contains(draw.prim)
                    if polygonal && renderState.cullFront
                        && renderState.cullBack {
                        // Exact: nothing rasterizes.
                        state.culledDraws += 1
                        continue
                    }
                    let active = renderState.activeColorTargets
                    var targets: [Int: (key: String,
                                        target: ColorTarget)] = [:]
                    var formats: [Int: MTLPixelFormat] = [:]
                    for rt in active.isEmpty ? [0] : active {
                        if let made = colorTarget(
                            device: device, state: renderState,
                            rt: rt, presentHeight: presentHeight) {
                            targets[rt] = made
                            formats[rt] = made.target.format
                        }
                    }
                    guard targets.count
                            == (active.isEmpty ? 1 : active.count),
                          let primary = targets[active.first ?? 0],
                          let depth = depthTarget(
                              device: device, state: renderState,
                              width: primary.target.width,
                              height: primary.target.height),
                          let pipe = pipeline(
                              device: device, vsHash: draw.vsHash,
                              psHash: draw.psHash,
                              state: renderState,
                              formats: formats, active: active),
                          let depthStencil = depthState(
                              device: device, state: renderState)
                    else {
                        state.skippedDraws += 1
                        continue
                    }
                    let target = primary.target
                    if active.count > 1
                        || (!active.isEmpty && !active.contains(0)) {
                        state.mrtDraws += 1
                    }
                    let passKey = targets.keys.sorted().map {
                        "\($0):\(targets[$0]!.key)"
                    }.joined(separator: ",") + "|"
                        + renderState.depthKey(
                            height: target.height)
                    if encoder == nil || encoderKey != passKey {
                        encoder?.endEncoding()
                        encoder = nil
                        guard let cmd = commandBuffer() else {
                            state.skippedDraws += 1
                            continue
                        }
                        let pass = MTLRenderPassDescriptor()
                        for (rt, entry) in targets {
                            let att = pass.colorAttachments[rt]!
                            att.texture = entry.target.color
                            att.loadAction = .load
                            if entry.target.samples > 1 {
                                att.resolveTexture =
                                    entry.target.resolved
                                att.storeAction =
                                    .multisampleResolve
                            } else {
                                att.storeAction = .store
                            }
                        }
                        pass.depthAttachment.texture = depth
                        pass.depthAttachment.loadAction = .load
                        pass.depthAttachment.storeAction = .store
                        pass.stencilAttachment.texture = depth
                        pass.stencilAttachment.loadAction = .load
                        pass.stencilAttachment.storeAction = .store
                        encoder = cmd.makeRenderCommandEncoder(
                            descriptor: pass)
                        encoderKey = passKey
                        lastColorKey = targets[0]?.key
                            ?? primary.key
                    }
                    guard let encoder else {
                        state.skippedDraws += 1
                        continue
                    }
                    let uniformBytes =
                        256 * 16 + 2 * 16 + 8 * 16 + 48 * 16 + 16
                    guard let vsUniforms = device.makeBuffer(
                              length: uniformBytes,
                              options: .storageModeShared),
                          let psUniforms = device.makeBuffer(
                              length: uniformBytes,
                              options: .storageModeShared)
                    else {
                        state.skippedDraws += 1
                        continue
                    }
                    Self.fillUniforms(vsUniforms, draw: draw,
                                      pixel: false)
                    Self.fillUniforms(psUniforms, draw: draw,
                                      pixel: true)
                    state.uniformUploads += 1
                    if renderState.blendEnable {
                        state.blendDraws += 1
                    }
                    if renderState.depthEnable {
                        state.depthDraws += 1
                    }
                    encoder.setRenderPipelineState(pipe)
                    encoder.setDepthStencilState(depthStencil)
                    encoder.setStencilReferenceValue(
                        renderState.stencilRef)
                    let f = renderState.blendFactor
                    encoder.setBlendColor(
                        red: f[0], green: f[1], blue: f[2],
                        alpha: f[3])
                    // Guest window space is Y-down; FACE bit set
                    // = front faces wind clockwise there.
                    encoder.setFrontFacing(
                        renderState.frontFaceCW
                            ? .clockwise : .counterClockwise)
                    encoder.setCullMode(
                        !polygonal ? .none
                            : renderState.cullFront ? .front
                            : renderState.cullBack ? .back : .none)
                    // Window scissor (all-zero BR = unset/full).
                    if renderState.scissorBR.x == 0
                        && renderState.scissorBR.y == 0 {
                        encoder.setScissorRect(MTLScissorRect(
                            x: 0, y: 0, width: target.width,
                            height: target.height))
                    } else {
                        let sc = renderState.scissorRect(
                            targetW: target.width,
                            targetH: target.height)
                        guard sc.w > 0, sc.h > 0 else {
                            state.scissoredDraws += 1
                            state.skippedDraws += 1
                            continue
                        }
                        encoder.setScissorRect(MTLScissorRect(
                            x: sc.x, y: sc.y, width: sc.w,
                            height: sc.h))
                    }
                    if let vp = renderState.hostViewport() {
                        state.viewportDraws += 1
                        encoder.setViewport(MTLViewport(
                            originX: vp.x, originY: vp.y,
                            width: vp.w, height: vp.h,
                            znear: vp.znear, zfar: vp.zfar))
                    } else if renderState.viewportXYEnabled {
                        // Enabled but inexpressible (flipped):
                        // skip + count, never render mirrored.
                        state.viewportUnsupported += 1
                        state.skippedDraws += 1
                        continue
                    } else {
                        // VTE XY not enabled / registers unset:
                        // full-target fallback, counted.
                        state.viewportUnsupported += 1
                        encoder.setViewport(MTLViewport(
                            originX: 0, originY: 0,
                            width: Double(target.width),
                            height: Double(target.height),
                            znear: 0, zfar: 1))
                    }
                    encoder.setVertexBuffer(vsUniforms, offset: 0,
                                            index: 0)
                    encoder.setVertexBuffer(mem, offset: 0, index: 1)
                    encoder.setFragmentBuffer(psUniforms, offset: 0,
                                              index: 0)
                    encoder.setFragmentBuffer(mem, offset: 0,
                                              index: 1)
                    let texs = textures(device: device, base: base,
                                        fetchRegs: draw.fetchRegs)
                    if texs.tex2d.count == 32 {
                        encoder.setFragmentTextures(texs.tex2d,
                                                    range: 0..<32)
                        encoder.setVertexTextures(texs.tex2d,
                                                  range: 0..<32)
                    } else if let placeholder {
                        encoder.setFragmentTextures(
                            Array(repeating: placeholder, count: 32),
                            range: 0..<32)
                        encoder.setVertexTextures(
                            Array(repeating: placeholder, count: 32),
                            range: 0..<32)
                    }
                    if texs.cube.count == 32 {
                        encoder.setFragmentTextures(texs.cube,
                                                    range: 32..<64)
                        encoder.setVertexTextures(texs.cube,
                                                  range: 32..<64)
                    } else if let placeholderCube {
                        encoder.setFragmentTextures(
                            Array(repeating: placeholderCube,
                                  count: 32), range: 32..<64)
                        encoder.setVertexTextures(
                            Array(repeating: placeholderCube,
                                  count: 32), range: 32..<64)
                    }
                    if texs.samplers.count == 32 {
                        encoder.setFragmentSamplerStates(
                            texs.samplers, range: 0..<32)
                        encoder.setVertexSamplerStates(
                            texs.samplers, range: 0..<32)
                    } else if let defaultSampler {
                        encoder.setFragmentSamplerStates(
                            Array(repeating: defaultSampler,
                                  count: 32), range: 0..<32)
                        encoder.setVertexSamplerStates(
                            Array(repeating: defaultSampler,
                                  count: 32), range: 0..<32)
                    }
                    if draw.srcSel == 2 {  // auto
                        encoder.drawPrimitives(
                            type: prim, vertexStart: 0,
                            vertexCount: Int(draw.indexCount))
                        state.encodedDraws += 1
                    } else {
                        let elem = draw.index32Bit ? 4 : 2
                        let bytes = Int(draw.indexCount) * elem
                        let src = base.advanced(
                            by: Int(draw.indexBase))
                        guard bytes > 0,
                              bytes <= 64 * 1024 * 1024,
                              let ib = device.makeBuffer(
                                  bytes: src, length: bytes,
                                  options: .storageModeShared)
                        else {
                            state.skippedDraws += 1
                            continue
                        }
                        encoder.drawIndexedPrimitives(
                            type: prim,
                            indexCount: Int(draw.indexCount),
                            indexType: draw.index32Bit
                                ? .uint32 : .uint16,
                            indexBuffer: ib, indexBufferOffset: 0)
                        state.encodedDraws += 1
                    }
                case .resolve(let resolve):
                    flush(wait: true)
                    executeResolve(device: device, base: base,
                                   resolve: resolve,
                                   presentHeight: presentHeight)
                }
            }
            flush(wait: false)
        }

        /// One resolve, after prior draws are flushed. Copy reads
        /// the matching EDRAM target (src select names RT0-3;
        /// MRT draws render every active RT, so any RT source
        /// with a matching base/format/pitch/msaa target copies;
        /// otherwise counted skipped).
        private func executeResolve(
            device: MTLDevice,
            base: UnsafeMutablePointer<UInt8>,
            resolve: GuestRasterState.Resolve,
            presentHeight: UInt32) {
            let state = GuestRasterState.shared
            let w = resolve.width
            let h = resolve.height
            guard resolve.destFormat == 6, !resolve.fromDepth,
                  w > 0, h > 0, w * h <= 64 * 1024 * 1024 else {
                state.resolvesSkipped += 1
                return
            }
            // Matching target may have been keyed at a different
            // height (scissor/viewport/present): pick the
            // shortest matching base/format/pitch/samples target
            // that covers the dest.
            let prefix = "\(resolve.colorBase)/"
                + "\(GuestRasterState.RenderState.baseFormat(resolve.colorFormat))/"
                + "\(resolve.surfacePitch)x"
            let suffix = "/\(resolve.samples)"
            let target = colorTargets
                .filter { $0.key.hasPrefix(prefix)
                          && $0.key.hasSuffix(suffix)
                          && $0.value.width >= w
                          && $0.value.height >= h }
                .values.min(by: { $0.height < $1.height })
            var executed = false
            if !resolve.copies {
                guard resolve.clearsColor else {
                    state.resolvesSkipped += 1
                    return
                }
                let c = resolve.colorClear
                var rgba = [UInt8](repeating: 0, count: w * h * 4)
                for i in 0..<(w * h) {
                    rgba[i * 4] = UInt8(c & 0xFF)
                    rgba[i * 4 + 1] = UInt8((c >> 8) & 0xFF)
                    rgba[i * 4 + 2] = UInt8((c >> 16) & 0xFF)
                    rgba[i * 4 + 3] = UInt8((c >> 24) & 0xFF)
                }
                executed = GuestTexture.tile8888(
                    base: base, address: resolve.destBase,
                    width: w, height: h, rgba: rgba)
            } else if let target, target.format == .bgra8Unorm,
                      target.width >= w, target.height >= h {
                var rgba = [UInt8](repeating: 0, count: w * h * 4)
                rgba.withUnsafeMutableBytes { buf in
                    if let ptr = buf.baseAddress {
                        target.resolved.getBytes(
                            ptr, bytesPerRow: w * 4,
                            from: MTLRegionMake2D(0, 0, w, h),
                            mipmapLevel: 0)
                    }
                }
                // BGRA attachment -> guest 8_8_8_8 red-low.
                for i in 0..<(w * h) {
                    rgba.swapAt(i * 4, i * 4 + 2)
                }
                executed = GuestTexture.tile8888(
                    base: base, address: resolve.destBase,
                    width: w, height: h, rgba: rgba)
            } else if let frontbuffer, target == nil,
                      frontbuffer.width >= w,
                      frontbuffer.height >= h {
                // No EDRAM target was ever drawn (e.g. resolve
                // before first draw): fall back to the presented
                // frontbuffer, documented — not a fake frame.
                var bgra = [UInt8](repeating: 0, count: w * h * 4)
                bgra.withUnsafeMutableBytes { buf in
                    if let ptr = buf.baseAddress {
                        frontbuffer.getBytes(
                            ptr, bytesPerRow: w * 4,
                            from: MTLRegionMake2D(0, 0, w, h),
                            mipmapLevel: 0)
                    }
                }
                for i in 0..<(w * h) {
                    bgra.swapAt(i * 4, i * 4 + 2)
                }
                executed = GuestTexture.tile8888(
                    base: base, address: resolve.destBase,
                    width: w, height: h, rgba: bgra)
            }
            if executed {
                state.resolvesExecuted += 1
            } else {
                state.resolvesSkipped += 1
            }
            // Post-resolve clears of the EDRAM surface itself.
            if resolve.clearsColor, let target {
                clearTarget(device: device, target: target,
                            resolve: resolve)
                state.rtClears += 1
            }
            if resolve.clearsDepth {
                // Depth targets are keyed by the EDRAM target
                // height (present/scissor/viewport), which can
                // differ from the resolve dest height h; the
                // clear pass attaches depth beside target.color,
                // so dimensions must match the target exactly.
                let depthKey = target.map {
                    "\(resolve.depthBase)/"
                        + "\(resolve.surfacePitch)x\($0.height)"
                        + "/\(resolve.samples)"
                }
                if let depthKey, let depth = depthTargets[depthKey],
                   let target {
                    clearDepth(device: device, depth: depth,
                               target: target, resolve: resolve)
                    state.depthClears += 1
                } else {
                    state.unsupportedState += 1
                }
            }
        }

        private func clearTarget(
            device: MTLDevice, target: ColorTarget,
            resolve: GuestRasterState.Resolve) {
            guard let cmd = queue?.makeCommandBuffer() else {
                return
            }
            let c = resolve.colorClear
            let pass = MTLRenderPassDescriptor()
            let att = pass.colorAttachments[0]!
            att.texture = target.color
            att.loadAction = .clear
            att.clearColor = MTLClearColor(
                red: Double(c & 0xFF) / 255,
                green: Double((c >> 8) & 0xFF) / 255,
                blue: Double((c >> 16) & 0xFF) / 255,
                alpha: Double((c >> 24) & 0xFF) / 255)
            if target.samples > 1 {
                att.resolveTexture = target.resolved
                att.storeAction = .multisampleResolve
            } else {
                att.storeAction = .store
            }
            if let enc = cmd.makeRenderCommandEncoder(
                descriptor: pass) {
                enc.endEncoding()
            }
            cmd.commit()
            cmd.waitUntilCompleted()
        }

        private func clearDepth(
            device: MTLDevice, depth: MTLTexture,
            target: ColorTarget,
            resolve: GuestRasterState.Resolve) {
            guard let cmd = queue?.makeCommandBuffer() else {
                return
            }
            let clear = resolve.depthClearValue
            let pass = MTLRenderPassDescriptor()
            let att = pass.colorAttachments[0]!
            att.texture = target.color
            att.loadAction = .load
            if target.samples > 1 {
                att.resolveTexture = target.resolved
                att.storeAction = .multisampleResolve
            } else {
                att.storeAction = .store
            }
            pass.depthAttachment.texture = depth
            pass.depthAttachment.loadAction = .clear
            pass.depthAttachment.clearDepth =
                min(max(clear.depth, 0), 1)
            pass.depthAttachment.storeAction = .store
            pass.stencilAttachment.texture = depth
            pass.stencilAttachment.loadAction = .clear
            pass.stencilAttachment.clearStencil = clear.stencil
            pass.stencilAttachment.storeAction = .store
            if let enc = cmd.makeRenderCommandEncoder(
                descriptor: pass) {
                enc.endEncoding()
            }
            cmd.commit()
            cmd.waitUntilCompleted()
        }

        func draw(in view: MTKView) {
            guard let device = view.device,
                  let drawable = view.currentDrawable else { return }
            if queue == nil { queue = device.makeCommandQueue() }
            let state = GuestRasterState.shared
            let present = state.present()

            // Ordered draws/resolves into EDRAM targets first.
            executeQueue(device: device, base: present.base,
                         presentHeight: present.height)

            // Frontbuffer upload: tiled resolve destinations are
            // untiled (RGBA red-low -> BGRA); linear assumed BGRA8.
            if present.count != lastPresentCount, present.fb != 0,
               let base = present.base, present.width > 0,
               present.height > 0 {
                lastPresentCount = present.count
                let w = Int(present.width), h = Int(present.height)
                if frontbuffer == nil || frontbufferSize != (w, h) {
                    let td = MTLTextureDescriptor.texture2DDescriptor(
                        pixelFormat: .bgra8Unorm, width: w, height: h,
                        mipmapped: false)
                    td.usage = [.shaderRead]
                    frontbuffer = device.makeTexture(descriptor: td)
                    frontbufferSize = (w, h)
                }
                if present.tiled,
                   var rgba = GuestTexture.untile8888(
                       base: base, address: present.fb,
                       width: w, height: h) {
                    for i in 0..<(w * h) {
                        rgba.swapAt(i * 4, i * 4 + 2)
                    }
                    rgba.withUnsafeBytes { buf in
                        if let ptr = buf.baseAddress {
                            frontbuffer?.replace(
                                region: MTLRegionMake2D(0, 0, w, h),
                                mipmapLevel: 0, withBytes: ptr,
                                bytesPerRow: w * 4)
                        }
                    }
                } else {
                    frontbuffer?.replace(
                        region: MTLRegionMake2D(0, 0, w, h),
                        mipmapLevel: 0,
                        withBytes: base.advanced(by: Int(present.fb)),
                        bytesPerRow: w * 4)
                }
                state.presentedFrames += 1
            }

            guard let buffer = queue?.makeCommandBuffer() else {
                return
            }
            // Blit frontbuffer if the guest swapped one; else the
            // last EDRAM target (real drawn pixels, RGBA -> BGRA
            // drawable needs a format-matching blit, so only
            // blit when formats match; otherwise clear frame).
            var blitSource: MTLTexture?
            if let frontbuffer {
                blitSource = frontbuffer
            } else if let key = lastColorKey,
                      let target = colorTargets[key],
                      target.format == .bgra8Unorm {
                blitSource = target.resolved
            }
            if blitSource == nil,
               let descriptor = view.currentRenderPassDescriptor,
               let clear = buffer.makeRenderCommandEncoder(
                   descriptor: descriptor) {
                clear.endEncoding()  // clear-only frame
            }
            if let source = blitSource,
               let blit = buffer.makeBlitCommandEncoder() {
                let dst = drawable.texture
                blit.copy(from: source, sourceSlice: 0,
                          sourceLevel: 0,
                          sourceOrigin: MTLOrigin(x: 0, y: 0, z: 0),
                          sourceSize: MTLSize(
                              width: min(source.width, dst.width),
                              height: min(source.height, dst.height),
                              depth: 1),
                          to: dst, destinationSlice: 0,
                          destinationLevel: 0,
                          destinationOrigin: MTLOrigin(x: 0, y: 0, z: 0))
                blit.endEncoding()
            }
            buffer.present(drawable)
            buffer.commit()
            framesPresented += 1
        }
    }
}
