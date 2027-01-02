// AppleX360 Metal bridge — original code, written for this project.
// Connects the guest shell's CAMetalLayer to a Xenos driver dylib
// (librexgpu-xenos-metal.dylib, built in private CI from pinned
// BSD-3-Clause XeniOS 0761cac + ReXGlue 0.13.1 runtime). No code copied
// from ibuhs/PortLibrary ports (unlicensed for copying; see NOTICES.md).
//
// Contract: the driver renders into the drawable texture we hand it each
// frame; we own device/queue/layer and presentation. Every failure is a
// loud error string, never a silent black screen. playable:false until
// M2 device boot evidence.
#pragma once
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

typedef struct ax360_metal_bridge ax360_metal_bridge;

// layer: CAMetalLayer* (void* so C/C++ callers need no ObjC headers).
// Returns NULL and fills err on failure.
ax360_metal_bridge* ax360_metal_bridge_create(void* layer, char* err, int err_len);
void ax360_metal_bridge_destroy(ax360_metal_bridge* b);

// Resize drawable (points * scale handled by caller via pixel size).
int ax360_metal_bridge_resize(ax360_metal_bridge* b, uint32_t w, uint32_t h,
                              char* err, int err_len);

// Acquire next drawable texture (id<MTLTexture> as void*) for the driver
// to render into. NULL + err if no drawable (occluded/resizing).
void* ax360_metal_bridge_next_texture(ax360_metal_bridge* b, char* err, int err_len);

// Present the texture from _next_texture. Returns frames presented total,
// or -1 + err. Synchronous shader/pipeline creation happens driver-side;
// this never blocks on a compile (prebuild store, see README).
long ax360_metal_bridge_present(ax360_metal_bridge* b, char* err, int err_len);

long ax360_metal_bridge_frames_presented(const ax360_metal_bridge* b);

#ifdef __cplusplus
}
#endif
