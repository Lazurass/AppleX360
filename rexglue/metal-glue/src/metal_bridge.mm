// AppleX360 Metal bridge implementation — original code.
// Owns MTLDevice/queue + CAMetalLayer presentation for the guest shell.
#import <Metal/Metal.h>
#import <QuartzCore/CAMetalLayer.h>
#include <cstdio>
#include <cstring>
#include "applex360/metal_bridge.h"

struct ax360_metal_bridge {
    id<MTLDevice> device;
    id<MTLCommandQueue> queue;
    CAMetalLayer* layer;
    id<CAMetalDrawable> drawable;
    long frames;
};

static void set_err(char* err, int len, const char* msg) {
    if (err && len > 0) std::snprintf(err, (size_t)len, "%s", msg);
}

extern "C" ax360_metal_bridge* ax360_metal_bridge_create(void* layer_v, char* err, int err_len) {
    if (!layer_v) { set_err(err, err_len, "metal_bridge: null CAMetalLayer"); return nullptr; }
    id<MTLDevice> device = MTLCreateSystemDefaultDevice();
    if (!device) { set_err(err, err_len, "metal_bridge: no Metal device"); return nullptr; }
    id<MTLCommandQueue> queue = [device newCommandQueue];
    if (!queue) { set_err(err, err_len, "metal_bridge: no command queue"); return nullptr; }
    auto* b = new ax360_metal_bridge();
    b->device = device; b->queue = queue;
    b->layer = (__bridge CAMetalLayer*)layer_v;
    b->layer.device = device;
    b->layer.pixelFormat = MTLPixelFormatBGRA8Unorm;
    b->layer.framebufferOnly = NO;  // driver renders into drawable directly
    b->drawable = nil; b->frames = 0;
    return b;
}

extern "C" void ax360_metal_bridge_destroy(ax360_metal_bridge* b) { delete b; }

extern "C" int ax360_metal_bridge_resize(ax360_metal_bridge* b, uint32_t w, uint32_t h,
                                         char* err, int err_len) {
    if (!b || w == 0 || h == 0) { set_err(err, err_len, "metal_bridge: bad resize"); return -1; }
    b->layer.drawableSize = CGSizeMake(w, h);
    return 0;
}

extern "C" void* ax360_metal_bridge_next_texture(ax360_metal_bridge* b, char* err, int err_len) {
    if (!b) { set_err(err, err_len, "metal_bridge: null bridge"); return nullptr; }
    b->drawable = [b->layer nextDrawable];
    if (!b->drawable) { set_err(err, err_len, "metal_bridge: no drawable (occluded?)"); return nullptr; }
    return (__bridge void*)b->drawable.texture;
}

extern "C" long ax360_metal_bridge_present(ax360_metal_bridge* b, char* err, int err_len) {
    if (!b || !b->drawable) { set_err(err, err_len, "metal_bridge: present without drawable"); return -1; }
    id<MTLCommandBuffer> cb = [b->queue commandBuffer];
    if (!cb) { set_err(err, err_len, "metal_bridge: no command buffer"); return -1; }
    [cb presentDrawable:b->drawable];
    [cb commit];
    b->drawable = nil;
    return ++b->frames;
}

extern "C" long ax360_metal_bridge_frames_presented(const ax360_metal_bridge* b) {
    return b ? b->frames : -1;
}
