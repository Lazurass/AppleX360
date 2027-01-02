# AppleX360 guest app — original CMake. Runs ONLY in user's private CI:
# links generated C++ (game derivative, never public) + pinned ReXGlue
# runtime + XeniOS Metal driver + our metal-glue into Guest.app.
# Every missing input is a loud FATAL_ERROR; no fake IPA.
cmake_minimum_required(VERSION 3.24)
project(applex360_guest C CXX OBJCXX)
set(CMAKE_CXX_STANDARD 23)  # verified: generated C++ is C++23

foreach(var GENERATED_DIR REXGLUE_IOS_BUILD METAL_DRIVER MOLTENVK_IOS)
  if(NOT DEFINED ${var} OR NOT EXISTS "${${var}}")
    message(FATAL_ERROR "guest-app: ${var} missing/unset (${${var}}); private-CI inputs required")
  endif()
endforeach()
if(NOT CMAKE_SYSTEM_NAME STREQUAL "iOS")
  message(FATAL_ERROR "guest-app: iOS only (iphoneos arm64, deployment 18.0)")
endif()

# Verified: codegen emits sources.cmake + <proj>_init/register/recomp.N.cpp;
# runtime build produces .dylib modules (out/ios-arm64), not .a archives.
file(GLOB GENERATED_SOURCES "${GENERATED_DIR}/generated/*.cpp" "${GENERATED_DIR}/*.cpp"
     "${GENERATED_DIR}/generated/default/*.cpp")
if(NOT GENERATED_SOURCES)
  message(FATAL_ERROR "guest-app: no generated C++ under ${GENERATED_DIR}")
endif()
file(GLOB_RECURSE RUNTIME_DYLIBS "${REXGLUE_IOS_BUILD}/*.dylib")
if(NOT RUNTIME_DYLIBS)
  message(FATAL_ERROR "guest-app: no runtime .dylib under ${REXGLUE_IOS_BUILD} (expected out/ios-arm64 modules)")
endif()
add_library(applex360_generated OBJECT ${GENERATED_SOURCES})
target_compile_options(applex360_generated PRIVATE -O1 -fno-char8_t -fno-strict-aliasing)
target_compile_definitions(applex360_generated PRIVATE REX_PHYSICAL_OFFSET_IN_CODE=1)

add_subdirectory(../metal-glue metal-glue)
add_executable(Guest MACOSX_BUNDLE main.mm $<TARGET_OBJECTS:applex360_generated>)
target_compile_options(Guest PRIVATE -O1)
set_target_properties(Guest PROPERTIES BUILD_RPATH "@executable_path/Frameworks"
  INSTALL_RPATH "@executable_path/Frameworks")
target_link_libraries(Guest PRIVATE applex360_metal_glue ${RUNTIME_DYLIBS}
  "${METAL_DRIVER}" "${MOLTENVK_IOS}"
  "-framework Metal" "-framework QuartzCore" "-framework UIKit"
  "-framework Foundation" "-framework GameController" "-framework AVFoundation")
set_target_properties(Guest PROPERTIES
  MACOSX_BUNDLE_INFO_PLIST "${CMAKE_CURRENT_SOURCE_DIR}/Info.plist"
  XCODE_ATTRIBUTE_CODE_SIGN_ENTITLEMENTS "${CMAKE_CURRENT_SOURCE_DIR}/Guest.entitlements"
  XCODE_ATTRIBUTE_CODE_SIGNING_ALLOWED "NO")
# Driver dylib must ride in Frameworks/ for recursive external signing.
# Runtime modules + Metal driver ride in Frameworks/ (verified recipe).
foreach(dylib ${RUNTIME_DYLIBS})
  add_custom_command(TARGET Guest POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E make_directory "$<TARGET_BUNDLE_DIR:Guest>/Frameworks"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different "${dylib}"
            "$<TARGET_BUNDLE_DIR:Guest>/Frameworks/")
endforeach()
add_custom_command(TARGET Guest POST_BUILD
  COMMAND ${CMAKE_COMMAND} -E copy_if_different "${METAL_DRIVER}"
          "$<TARGET_BUNDLE_DIR:Guest>/Frameworks/librexgpu-xenos-metal.dylib")
