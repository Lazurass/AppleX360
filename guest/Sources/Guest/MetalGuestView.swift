import MetalKit
import SwiftUI

/// Metal guest view: clear + frontbuffer blit + queued draw encode
/// + texture upload + EDRAM resolve execution.
///
/// Honest scope: present untiles a tiled frontbuffer (resolve
/// destination, 8_8_8_8 red-low -> BGRA) or uploads linear BGRA8
/// as-is (documented assumption). Queued draws encode only when
/// the VS+PS MSL pipelines compile and a guest-memory MTLBuffer
/// can be wrapped; otherwise counted skipped. Textures upload
/// from the draw's fetch-constant snapshot via GuestTexture
/// (untile + DXT decode, content-hash cache); unsupported slots
/// bind a 1x1 placeholder and are counted. Resolves execute
/// before draws each frame (separate queues, ordering approx):
/// clear-only fills the tiled guest dest, copy reads back the
/// current frontbuffer texture into the tiled dest; depth-source
/// / non-8_8_8_8 dest / no frontbuffer yet = counted skipped.
/// No EDRAM render target exists yet, so copy source is the
/// presented frontbuffer, not true EDRAM — no fake frames.
/// Settings: resolution scale (drawable size), FPS cap; MSAA
/// recorded (needs multisample target).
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
        private var pipelines: [UInt64: MTLRenderPipelineState] = [:]
        private var failedPipelines: Set<UInt64> = []
        private var guestBuffer: MTLBuffer?
        private var guestBufferTried = false
        private var placeholder: MTLTexture?
        private var sampler: MTLSamplerState?
        private var textureCache: [String: MTLTexture] = [:]
        private(set) var framesPresented = 0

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

        private func pipeline(device: MTLDevice, vsHash: UInt32,
                              psHash: UInt32)
            -> MTLRenderPipelineState? {
            let key = UInt64(vsHash) << 32 | UInt64(psHash)
            if let p = pipelines[key] { return p }
            if failedPipelines.contains(key) { return nil }
            let state = GuestRasterState.shared
            guard let vs = state.shader(hash: vsHash),
                  let ps = state.shader(hash: psHash),
                  let vsLib = try? device.makeLibrary(source: vs.msl,
                                                      options: nil),
                  let psLib = try? device.makeLibrary(source: ps.msl,
                                                      options: nil),
                  let vfn = vsLib.makeFunction(name: "xenos_vs"),
                  let pfn = psLib.makeFunction(name: "xenos_ps")
            else {
                failedPipelines.insert(key)
                return nil
            }
            let desc = MTLRenderPipelineDescriptor()
            desc.vertexFunction = vfn
            desc.fragmentFunction = pfn
            desc.colorAttachments[0].pixelFormat = .bgra8Unorm
            guard let p = try? device.makeRenderPipelineState(
                descriptor: desc) else {
                failedPipelines.insert(key)
                return nil
            }
            pipelines[key] = p
            return p
        }

        private func guestMemBuffer(device: MTLDevice,
                                    base: UnsafeMutablePointer<UInt8>)
            -> MTLBuffer? {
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

        /// Upload (or reuse) textures for one draw's fetch-constant
        /// snapshot. Returns 32 textures; unsupported slots get the
        /// placeholder and are counted.
        private func textures(device: MTLDevice,
                              base: UnsafeMutablePointer<UInt8>,
                              fetchRegs: [UInt32]) -> [MTLTexture] {
            let state = GuestRasterState.shared
            var out: [MTLTexture] = []
            for slot in 0..<32 {
                let d = Array(fetchRegs[(slot * 6)..<(slot * 6 + 6)])
                guard let fetch = GuestTexture.decodeFetch(d),
                      fetch.valid else {
                    if let placeholder { out.append(placeholder) }
                    continue
                }
                guard let hash = GuestTexture.sourceHash(
                        base: base, fetch: fetch) else {
                    state.textureUnsupported += 1
                    if let placeholder { out.append(placeholder) }
                    continue
                }
                let key = "\(fetch.baseAddress)-\(fetch.width)x"
                    + "\(fetch.height)-\(fetch.format)-"
                    + "\(fetch.tiled)-\(fetch.endian)-\(hash)"
                if let cached = textureCache[key] {
                    state.textureCacheHits += 1
                    out.append(cached)
                    continue
                }
                guard let decoded = GuestTexture.decodeRGBA8(
                        base: base, fetch: fetch) else {
                    state.textureUnsupported += 1
                    if let placeholder { out.append(placeholder) }
                    continue
                }
                let td = MTLTextureDescriptor.texture2DDescriptor(
                    pixelFormat: .rgba8Unorm, width: decoded.width,
                    height: decoded.height, mipmapped: false)
                td.usage = [.shaderRead]
                guard let tex = device.makeTexture(descriptor: td)
                else {
                    state.textureUnsupported += 1
                    if let placeholder { out.append(placeholder) }
                    continue
                }
                decoded.rgba.withUnsafeBytes { buf in
                    if let ptr = buf.baseAddress {
                        tex.replace(
                            region: MTLRegionMake2D(
                                0, 0, decoded.width, decoded.height),
                            mipmapLevel: 0, withBytes: ptr,
                            bytesPerRow: decoded.width * 4)
                    }
                }
                if textureCache.count > 512 {
                    textureCache.removeAll()  // bounded, re-upload
                }
                textureCache[key] = tex
                state.textureUploads += 1
                out.append(tex)
            }
            return out
        }

        /// Execute queued EDRAM resolves into guest memory.
        private func executeResolves(
            base: UnsafeMutablePointer<UInt8>?) {
            let state = GuestRasterState.shared
            let resolves = state.drainResolves()
            if resolves.isEmpty { return }
            guard let base else {
                state.resolvesSkipped += resolves.count
                return
            }
            for resolve in resolves {
                let w = resolve.width
                let h = resolve.height
                guard resolve.destFormat == 6, !resolve.fromDepth,
                      w > 0, h > 0, w * h <= 64 * 1024 * 1024 else {
                    state.resolvesSkipped += 1
                    continue
                }
                if !resolve.copies {
                    guard resolve.clearsColor else {
                        state.resolvesSkipped += 1
                        continue
                    }
                    let c = resolve.colorClear
                    var rgba = [UInt8](repeating: 0, count: w * h * 4)
                    for i in 0..<(w * h) {
                        rgba[i * 4] = UInt8(c & 0xFF)
                        rgba[i * 4 + 1] = UInt8((c >> 8) & 0xFF)
                        rgba[i * 4 + 2] = UInt8((c >> 16) & 0xFF)
                        rgba[i * 4 + 3] = UInt8((c >> 24) & 0xFF)
                    }
                    if GuestTexture.tile8888(
                        base: base, address: resolve.destBase,
                        width: w, height: h, rgba: rgba) {
                        state.resolvesExecuted += 1
                    } else {
                        state.resolvesSkipped += 1
                    }
                    continue
                }
                // Copy: source is the presented frontbuffer texture
                // (no EDRAM render target yet — documented).
                guard let frontbuffer,
                      frontbuffer.width >= w,
                      frontbuffer.height >= h else {
                    state.resolvesSkipped += 1
                    continue
                }
                var bgra = [UInt8](repeating: 0, count: w * h * 4)
                bgra.withUnsafeMutableBytes { buf in
                    if let ptr = buf.baseAddress {
                        frontbuffer.getBytes(
                            ptr, bytesPerRow: w * 4,
                            from: MTLRegionMake2D(0, 0, w, h),
                            mipmapLevel: 0)
                    }
                }
                // BGRA -> RGBA (guest 8_8_8_8 is red-low).
                for i in 0..<(w * h) {
                    bgra.swapAt(i * 4, i * 4 + 2)
                }
                if GuestTexture.tile8888(
                    base: base, address: resolve.destBase,
                    width: w, height: h, rgba: bgra) {
                    state.resolvesExecuted += 1
                } else {
                    state.resolvesSkipped += 1
                }
            }
        }

        /// Pack one stage's XenosUniforms from a draw snapshot.
        /// c[256] <- VS or PS ALU window; bools/loops/fetch shared.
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
        }

        private func encodeDraws(view: MTKView,
                                 descriptor: MTLRenderPassDescriptor,
                                 buffer: MTLCommandBuffer) -> Int {
            let state = GuestRasterState.shared
            let draws = state.drainDraws()
            if draws.isEmpty { return 0 }
            guard let device = view.device,
                  let base = state.present().base,
                  let mem = guestMemBuffer(device: device, base: base),
                  let encoder = buffer.makeRenderCommandEncoder(
                      descriptor: descriptor)
            else {
                state.skippedDraws += draws.count
                return draws.count
            }
            if placeholder == nil {
                let td = MTLTextureDescriptor.texture2DDescriptor(
                    pixelFormat: .bgra8Unorm, width: 1, height: 1,
                    mipmapped: false)
                placeholder = device.makeTexture(descriptor: td)
                let sd = MTLSamplerDescriptor()
                sd.minFilter = .linear
                sd.magFilter = .linear
                sampler = device.makeSamplerState(descriptor: sd)
            }
            // XenosUniforms: c[256] + bools[2] + loops[8] + fetch[48].
            // Uploaded per draw, per stage from the draw's uniform
            // snapshot: vertex buffer gets the VS ALU window,
            // fragment buffer the PS window; bool/loop/fetch
            // windows are shared by both stages.
            let uniformBytes = 256 * 16 + 2 * 16 + 8 * 16 + 48 * 16
            for draw in draws {
                guard let prim = primType(draw.prim),
                      let pipe = pipeline(device: device,
                                          vsHash: draw.vsHash,
                                          psHash: draw.psHash),
                      draw.indexCount > 0
                else {
                    state.skippedDraws += 1
                    continue
                }
                guard draw.constRegs.count == 2088,
                      draw.fetchRegs.count == 192,
                      let vsUniforms = device.makeBuffer(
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
                encoder.setRenderPipelineState(pipe)
                encoder.setVertexBuffer(vsUniforms, offset: 0,
                                        index: 0)
                encoder.setVertexBuffer(mem, offset: 0, index: 1)
                encoder.setFragmentBuffer(psUniforms, offset: 0,
                                          index: 0)
                encoder.setFragmentBuffer(mem, offset: 0, index: 1)
                let texs = textures(device: device, base: base,
                                    fetchRegs: draw.fetchRegs)
                if texs.count == 32 {
                    encoder.setFragmentTextures(texs, range: 0..<32)
                    encoder.setVertexTextures(texs, range: 0..<32)
                } else if let placeholder {
                    encoder.setFragmentTextures(
                        Array(repeating: placeholder, count: 32),
                        range: 0..<32)
                    encoder.setVertexTextures(
                        Array(repeating: placeholder, count: 32),
                        range: 0..<32)
                }
                if let sampler {
                    encoder.setFragmentSamplerState(sampler, index: 0)
                    encoder.setVertexSamplerState(sampler, index: 0)
                }
                if draw.srcSel == 2 {  // auto
                    encoder.drawPrimitives(
                        type: prim, vertexStart: 0,
                        vertexCount: Int(draw.indexCount))
                    state.encodedDraws += 1
                } else {
                    // Indexed/inline: copy index bytes from guest.
                    let elem = draw.index32Bit ? 4 : 2
                    let bytes = Int(draw.indexCount) * elem
                    let src = base.advanced(by: Int(draw.indexBase))
                    guard bytes > 0, bytes <= 64 * 1024 * 1024,
                          let ib = device.makeBuffer(
                              bytes: src, length: bytes,
                              options: .storageModeShared)
                    else {
                        state.skippedDraws += 1
                        continue
                    }
                    encoder.drawIndexedPrimitives(
                        type: prim, indexCount: Int(draw.indexCount),
                        indexType: draw.index32Bit ? .uint32 : .uint16,
                        indexBuffer: ib, indexBufferOffset: 0)
                    state.encodedDraws += 1
                }
            }
            encoder.endEncoding()
            return draws.count
        }

        func draw(in view: MTKView) {
            guard let device = view.device,
                  let drawable = view.currentDrawable else { return }
            if queue == nil { queue = device.makeCommandQueue() }
            guard let buffer = queue?.makeCommandBuffer() else { return }
            let state = GuestRasterState.shared
            let present = state.present()

            // Resolves first (separate queues; ordering approx).
            executeResolves(base: present.base)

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

            var drawPass = 0
            if let descriptor = view.currentRenderPassDescriptor {
                drawPass = encodeDraws(view: view,
                                       descriptor: descriptor,
                                       buffer: buffer)
                if drawPass == 0, frontbuffer == nil,
                   let clear = buffer.makeRenderCommandEncoder(
                       descriptor: descriptor) {
                    clear.endEncoding()  // clear-only frame
                }
            }
            if let frontbuffer,
               let blit = buffer.makeBlitCommandEncoder() {
                let dst = drawable.texture
                blit.copy(from: frontbuffer, sourceSlice: 0,
                          sourceLevel: 0,
                          sourceOrigin: MTLOrigin(x: 0, y: 0, z: 0),
                          sourceSize: MTLSize(
                              width: min(frontbuffer.width, dst.width),
                              height: min(frontbuffer.height, dst.height),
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
