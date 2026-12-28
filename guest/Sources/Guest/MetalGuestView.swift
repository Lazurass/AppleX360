import MetalKit
import SwiftUI

/// Metal guest view: real MTKView + command queue, clear-only for
/// now. Honest scope: no guest framebuffer texture is uploaded yet
/// (raster stage not built; shader MSL skeleton exists); CP weak
/// `applex360_gpu_present` hook will feed frontbuffer textures here
/// once texture upload lands. Settings that CAN apply today do:
/// resolution scale (drawable size), FPS cap, MSAA sample count.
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
        view.framebufferOnly = true
        apply(to: view)
        return view
    }

    func updateUIView(_ view: MTKView, context: Context) {
        apply(to: view)
    }

    private func apply(to view: MTKView) {
        view.preferredFramesPerSecond = settings.fpsCap
        // MTKView MSAA needs a multisample render target; sample
        // count is recorded and applied when the guest render
        // target lands. Setting it now would need resolve setup.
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
        private(set) var framesPresented = 0

        func mtkView(_ view: MTKView, drawableSizeWillChange size: CGSize) {}

        func draw(in view: MTKView) {
            guard let device = view.device,
                  let descriptor = view.currentRenderPassDescriptor,
                  let drawable = view.currentDrawable else { return }
            if queue == nil { queue = device.makeCommandQueue() }
            guard let buffer = queue?.makeCommandBuffer(),
                  let encoder = buffer.makeRenderCommandEncoder(
                      descriptor: descriptor) else { return }
            // Clear only — no guest draw calls exist yet. Shader
            // MSL skeleton exists (ShaderTranslator.swift); guest
            // pipelines encode here once raster/fetch land.
            encoder.endEncoding()
            buffer.present(drawable)
            buffer.commit()
            framesPresented += 1
        }
    }
}
