cmake_minimum_required(VERSION 3.20)
project(kova_web_transport C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

include(FetchContent)
find_package(PkgConfig REQUIRED)
pkg_check_modules(GNUTLS REQUIRED IMPORTED_TARGET gnutls>=3.7.2)

# Allow callers/CI to pre-populate a tarball cache directory to avoid repeat downloads.
set(KOVA_WEB_DEPS_CACHE "" CACHE PATH "Optional directory holding pinned nghttp2/ngtcp2/nghttp3 tarballs")

function(kova_resolve_tarball out_var filename url)
  if(KOVA_WEB_DEPS_CACHE AND EXISTS "${KOVA_WEB_DEPS_CACHE}/${filename}")
    set(${out_var} "${KOVA_WEB_DEPS_CACHE}/${filename}" PARENT_SCOPE)
  else()
    set(${out_var} "${url}" PARENT_SCOPE)
  endif()
endfunction()

kova_resolve_tarball(NGHTTP2_URL
  "nghttp2-1.72.0.tar.gz"
  "https://github.com/nghttp2/nghttp2/releases/download/v1.72.0/nghttp2-1.72.0.tar.gz")
kova_resolve_tarball(NGTCP2_URL
  "ngtcp2-1.27.0.tar.gz"
  "https://github.com/ngtcp2/ngtcp2/releases/download/v1.27.0/ngtcp2-1.27.0.tar.gz")
kova_resolve_tarball(NGHTTP3_URL
  "nghttp3-1.20.0.tar.gz"
  "https://github.com/ngtcp2/nghttp3/releases/download/v1.20.0/nghttp3-1.20.0.tar.gz")

# nghttp2, ngtcp2, and nghttp3 each define an unconditional `check` target.
# Define the override ONCE so `_add_custom_target` always refers to CMake's builtin.
set(_KOVA_CUR_NGLIB "")
function(add_custom_target target_name)
  if("${target_name}" STREQUAL "check" AND _KOVA_CUR_NGLIB)
    _add_custom_target("check_${_KOVA_CUR_NGLIB}" ${ARGN})
  else()
    _add_custom_target("${target_name}" ${ARGN})
  endif()
endfunction()

macro(kova_fetch_nglib lib_name)
  set(_KOVA_CUR_NGLIB "${lib_name}")
  FetchContent_MakeAvailable(${lib_name})
  set(_KOVA_CUR_NGLIB "")
endmacro()

# --- nghttp2 (pure C static library only) ---
set(ENABLE_LIB_ONLY ON CACHE BOOL "" FORCE)
set(BUILD_STATIC_LIBS ON CACHE BOOL "" FORCE)
set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
set(ENABLE_DOC OFF CACHE BOOL "" FORCE)
set(BUILD_TESTING OFF CACHE BOOL "" FORCE)
set(ENABLE_WERROR OFF CACHE BOOL "" FORCE)

FetchContent_Declare(
  nghttp2
  URL "${NGHTTP2_URL}"
  URL_HASH SHA256=443b05d6cae9ffe934257d350c6fb93a68d0a082503f09030a08f4b32d798dcd
  DOWNLOAD_EXTRACT_TIMESTAMP TRUE
)
kova_fetch_nglib(nghttp2)

# --- ngtcp2 (pure C static library + GnuTLS QUIC crypto backend) ---
set(ENABLE_STATIC_LIB ON CACHE BOOL "" FORCE)
set(ENABLE_SHARED_LIB OFF CACHE BOOL "" FORCE)
set(ENABLE_GNUTLS ON CACHE BOOL "" FORCE)
set(ENABLE_OPENSSL OFF CACHE BOOL "" FORCE)
set(ENABLE_BORINGSSL OFF CACHE BOOL "" FORCE)
set(ENABLE_PICOTLS OFF CACHE BOOL "" FORCE)
set(ENABLE_WOLFSSL OFF CACHE BOOL "" FORCE)
set(ENABLE_JEMALLOC OFF CACHE BOOL "" FORCE)
if(GNUTLS_INCLUDEDIR AND EXISTS "${GNUTLS_INCLUDEDIR}/gnutls/gnutls.h")
  set(GNUTLS_INCLUDE_DIR "${GNUTLS_INCLUDEDIR}" CACHE PATH "" FORCE)
endif()

FetchContent_Declare(
  ngtcp2
  URL "${NGTCP2_URL}"
  URL_HASH SHA256=de9ca2a5b23715d465af6345272155a629fff0c4cd61e2cf4d60d1605dd22f77
  DOWNLOAD_EXTRACT_TIMESTAMP TRUE
)
kova_fetch_nglib(ngtcp2)

# --- nghttp3 (pure C static library only) ---
FetchContent_Declare(
  nghttp3
  URL "${NGHTTP3_URL}"
  URL_HASH SHA256=ecc01ef634268eddc7a6e817466aa919cb9b7695606ab2aaf5f19d67da38fdd7
  DOWNLOAD_EXTRACT_TIMESTAMP TRUE
)
kova_fetch_nglib(nghttp3)

add_library(kova_web_transport_core STATIC
  src/transport_common.c
  src/h2_backend.c
  src/quic_backend.c
  src/h3_backend.c
)

target_include_directories(kova_web_transport_core
  PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}/include"
  PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/src"
    "${nghttp2_SOURCE_DIR}/lib/includes"
    "${nghttp2_BINARY_DIR}/lib/includes"
    "${ngtcp2_SOURCE_DIR}/lib/includes"
    "${ngtcp2_BINARY_DIR}/lib/includes"
    "${ngtcp2_SOURCE_DIR}/crypto/includes"
    "${nghttp3_SOURCE_DIR}/lib/includes"
    "${nghttp3_BINARY_DIR}/lib/includes"
)

target_link_libraries(kova_web_transport_core
  PRIVATE
    nghttp2_static
    ngtcp2_static
    ngtcp2_crypto_gnutls_static
    nghttp3_static
    PkgConfig::GNUTLS
)

if(UNIX AND NOT APPLE)
  target_link_libraries(kova_web_transport_core PRIVATE pthread)
endif()

target_compile_options(kova_web_transport_core PRIVATE -Wall -Wextra -Wno-unused-parameter)

# Bundle core + nghttp2 + ngtcp2 + ngtcp2_crypto_gnutls + nghttp3 into a single
# self-contained archive `libkova_web_transport.a` for one-flag Kova linking.
set(BUNDLE_ARCHIVE "${CMAKE_CURRENT_BINARY_DIR}/libkova_web_transport.a")

if(APPLE)
  add_custom_command(
    OUTPUT "${BUNDLE_ARCHIVE}"
    COMMAND /usr/bin/libtool -static -o "${BUNDLE_ARCHIVE}"
      $<TARGET_FILE:kova_web_transport_core>
      $<TARGET_FILE:nghttp2_static>
      $<TARGET_FILE:ngtcp2_static>
      $<TARGET_FILE:ngtcp2_crypto_gnutls_static>
      $<TARGET_FILE:nghttp3_static>
    DEPENDS
      kova_web_transport_core
      nghttp2_static
      ngtcp2_static
      ngtcp2_crypto_gnutls_static
      nghttp3_static
    COMMENT "Bundling libkova_web_transport.a via libtool"
  )
else()
  add_custom_command(
    OUTPUT "${BUNDLE_ARCHIVE}"
    COMMAND "${CMAKE_COMMAND}"
      "-DOUTPUT=${BUNDLE_ARCHIVE}"
      "-DAR=${CMAKE_AR}"
      "-DBUILD_DIR=${CMAKE_CURRENT_BINARY_DIR}"
      "-DLIB1=$<TARGET_FILE:kova_web_transport_core>"
      "-DLIB2=$<TARGET_FILE:nghttp2_static>"
      "-DLIB3=$<TARGET_FILE:ngtcp2_static>"
      "-DLIB4=$<TARGET_FILE:ngtcp2_crypto_gnutls_static>"
      "-DLIB5=$<TARGET_FILE:nghttp3_static>"
      -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/bundle_ar.cmake"
    DEPENDS
      "${CMAKE_CURRENT_SOURCE_DIR}/cmake/bundle_ar.cmake"
      kova_web_transport_core
      nghttp2_static
      ngtcp2_static
      ngtcp2_crypto_gnutls_static
      nghttp3_static
    COMMENT "Bundling libkova_web_transport.a via ar -M"
    VERBATIM
  )
endif()

add_custom_target(kova_web_transport ALL DEPENDS "${BUNDLE_ARCHIVE}")

# Native C ABI smoke test binary linked against the exact bundled archive
option(KOVA_WEB_BUILD_C_TESTS "Build native C ABI smoke tests" ON)
if(KOVA_WEB_BUILD_C_TESTS)
  enable_testing()
  add_executable(test_transport_abi tests/test_transport_abi.c)
  add_dependencies(test_transport_abi kova_web_transport)
  target_compile_options(test_transport_abi PRIVATE -UNDEBUG)
  target_include_directories(test_transport_abi PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/include")
  target_link_libraries(test_transport_abi PRIVATE
    "${BUNDLE_ARCHIVE}"
    PkgConfig::GNUTLS
  )
  if(UNIX AND NOT APPLE)
    target_link_libraries(test_transport_abi PRIVATE pthread)
  endif()
  add_test(NAME test_transport_abi COMMAND test_transport_abi)
endif()
