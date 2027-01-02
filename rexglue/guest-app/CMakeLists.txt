# AppleX360 guest app — original CMake. Runs ONLY in user's private CI.
# Claude pivot 2027-01-02: rexgpu-xenos-vulkan + MoltenVK; NO Metal
# driver, NO glue. Generated C++ (game derivative, never
# public) + pinned ReXGlue SDK via add_subdirectory.
cmake_minimum_required(VERSION 3.25)
project(applex360_guest CXX)
set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
foreach(var GENERATED_DIR REXSDK_DIR)
  if(NOT DEFINED ${var} OR NOT EXISTS "${${var}}")
    message(FATAL_ERROR "guest-app: ${var} missing/unset (${${var}}); private-CI inputs required")
  endif()
endforeach()
if(NOT CMAKE_SYSTEM_NAME STREQUAL "iOS")
  message(FATAL_ERROR "guest-app: iOS only (iphoneos arm64, deployment 18.0)")
endif()
if(NOT EXISTS "${GENERATED_DIR}/sources.cmake")
  message(FATAL_ERROR "guest-app: no sources.cmake under ${GENERATED_DIR} (codegen first)")
endif()

add_subdirectory("${REXSDK_DIR}" rexglue-sdk)
include("${GENERATED_DIR}/sources.cmake")  # GENERATED_SOURCES, GENERATED_PREFIX
if(NOT GENERATED_SOURCES OR NOT GENERATED_PREFIX)
  message(FATAL_ERROR "guest-app: sources.cmake empty (GENERATED_SOURCES/PREFIX)")
endif()
# rexglue_apply_recomp_settings requires rexglue_project state; set it
# up directly (rexglue_project itself would add a host codegen target
# expecting <name>_manifest.toml beside this file).
set_property(GLOBAL PROPERTY REXGLUE_PROJECT_NAME "${GENERATED_PREFIX}")
rexglue_recomp_options(REXGLUE_RECOMP_OPTIONS _rexglue_recomp_optimized)

add_library(gen OBJECT ${GENERATED_SOURCES})
target_include_directories(gen PRIVATE "${GENERATED_DIR}")
target_link_libraries(gen PRIVATE rex::sdk)
rexglue_apply_target_settings(gen)
rexglue_apply_recomp_settings(gen "${GENERATED_DIR}/${GENERATED_PREFIX}_pch.h")

# main.cpp generated from template with the codegen prefix
# (resources/templates/init/main_cpp.inja shape + SDL3 iOS entry).
configure_file("${CMAKE_CURRENT_SOURCE_DIR}/main.cpp.in"
               "${CMAKE_CURRENT_BINARY_DIR}/main.cpp" @ONLY)
add_executable(Guest MACOSX_BUNDLE "${CMAKE_CURRENT_BINARY_DIR}/main.cpp")
target_include_directories(Guest PRIVATE "${GENERATED_DIR}")
# SDL audit v0.13.1: rexui-sdl3 links SDL3::SDL3 PRIVATE, so impl
# does NOT reach Guest transitively; Headers alone leaves SDL_main
# undefined. Link implementation target when present.
if(TARGET SDL3::SDL3)
  target_link_libraries(Guest PRIVATE gen rex::sdk SDL3::SDL3)
else()
  message(FATAL_ERROR "guest-app: SDL3::SDL3 target missing (Headers-only would not link SDL impl)")
endif()
add_dependencies(Guest rexgpu-xenos-vulkan rexapu-sdl3 rexhid-sdl3 rexui-sdl3)
set_target_properties(Guest PROPERTIES
  BUILD_WITH_INSTALL_RPATH ON
  INSTALL_RPATH "@executable_path/Frameworks"
  MACOSX_BUNDLE_INFO_PLIST "${CMAKE_CURRENT_SOURCE_DIR}/Info.plist"
  XCODE_ATTRIBUTE_CODE_SIGN_ENTITLEMENTS "${CMAKE_CURRENT_SOURCE_DIR}/Guest.entitlements"
  XCODE_ATTRIBUTE_CODE_SIGNING_ALLOWED "NO")
