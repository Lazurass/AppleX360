# AppleX360 guest app — original CMake. Runs ONLY in user's private CI:
# links generated C++ (game derivative, never public) + pinned ReXGlue
# runtime + XeniOS Metal driver + our metal-glue into Guest.app.
# Every missing input is a loud FATAL_ERROR; no fake IPA.
cmake_minimum_required(VERSION 3.24)
project(applex360_guest C CXX OBJCXX)
set(CMAKE_CXX_STANDARD 17)

foreach(var GENERATED_DIR REXGLUE_IOS_BUILD METAL_DRIVER MOLTENVK_IOS)
  if(NOT DEFINED ${var} OR NOT EXISTS "${${var}}")
    message(FATAL_ERROR "guest-app: ${var} missing/unset (${${var}}); private-CI inputs required")
  endif()
endforeach()
if(NOT CMAKE_SYSTEM_NAME STREQUAL "iOS")
  message(FATAL_ERROR "guest-app: iOS only (iphoneos arm64, deployment 18.0)")
endif()

file(GLOB GENERATED_SOURCES "${GENERATED_DIR}/generated/*.cpp" "${GENERATED_DIR}/*.cpp")
if(NOT GENERATED_SOURCES)
  message(FATAL_ERROR "guest-app: no generated C++ under ${GENERATED_DIR}")
endif()
file(GLOB RUNTIME_LIBS "${REXGLUE_IOS_BUILD}/**/*.a")
if(NOT RUNTIME_LIBS)
  message(FATAL_ERROR "guest-app: no runtime .a under ${REXGLUE_IOS_BUILD}")
endif()

add_subdirectory(../metal-glue metal-glue)
add_executable(Guest MACOSX_BUNDLE ${GENERATED_SOURCES} main.mm)
target_compile_options(Guest PRIVATE -O1)
target_link_libraries(Guest PRIVATE applex360_metal_glue ${RUNTIME_LIBS}
  "${METAL_DRIVER}" "${MOLTENVK_IOS}"
  "-framework Metal" "-framework QuartzCore" "-framework UIKit"
  "-framework Foundation" "-framework GameController" "-framework AVFoundation")
set_target_properties(Guest PROPERTIES
  MACOSX_BUNDLE_INFO_PLIST "${CMAKE_CURRENT_SOURCE_DIR}/Info.plist"
  XCODE_ATTRIBUTE_CODE_SIGN_ENTITLEMENTS "${CMAKE_CURRENT_SOURCE_DIR}/Guest.entitlements"
  XCODE_ATTRIBUTE_CODE_SIGNING_ALLOWED "NO")
# Driver dylib must ride in Frameworks/ for recursive external signing.
add_custom_command(TARGET Guest POST_BUILD
  COMMAND ${CMAKE_COMMAND} -E make_directory "$<TARGET_BUNDLE_DIR:Guest>/Frameworks"
  COMMAND ${CMAKE_COMMAND} -E copy_if_different "${METAL_DRIVER}"
          "$<TARGET_BUNDLE_DIR:Guest>/Frameworks/librexgpu-xenos-metal.dylib")
