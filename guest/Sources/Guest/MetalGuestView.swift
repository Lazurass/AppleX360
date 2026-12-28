import MetalKit
import SwiftUI

/// Metal guest view: clear + frontbuffer blit + queued draw encode.
///
/// Honest scope (raster/fetch stage): present uploads the guest
/// frontbuffer as LINEAR BGRA8 (tiled/EDRAM resolve not built, so a
/// tiled frontbuffer will look wrong, not fake-correct). Queued
/// draws encode only when the VS+PS MSL pipelines compile and a
/// guest-memory MTLBuffer can be wrapped; otherwise they are
/// counted skipped in GuestRasterState. Textures bind a 1x1
/// placeholder until texture upload from fetch constants lands.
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
            // XenosUniforms: c[256] + bools[2] + loops[8] + fetch[48]
            let uniformBytes = 256 * 16 + 2 * 16 + 8 * 16 + 48 * 16
            let uniforms = device.makeBuffer(length: uniformBytes,
                                             options: .storageModeShared)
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
                encoder.setRenderPipelineState(pipe)
                encoder.setVertexBuffer(uniforms, offset: 0, index: 0)
                encoder.setVertexBuffer(mem, offset: 0, index: 1)
                encoder.setFragmentBuffer(uniforms, offset: 0, index: 0)
                encoder.setFragmentBuffer(mem, offset: 0, index: 1)
                if let placeholder {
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

            // Frontbuffer upload (linear BGRA8 assumption).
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
                frontbuffer?.replace(
                    region: MTLRegionMake2D(0, 0, w, h), mipmapLevel: 0,
                    withBytes: base.advanced(by: Int(present.fb)),
                    bytesPerRow: w * 4)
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
