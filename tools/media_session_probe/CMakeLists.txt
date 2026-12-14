# WGTW: MediaSession probe build.
#
# Builds the MediaSession test driver against real OpenSSL DTLS and a
# project-local, pinned libSRTP (cisco/libsrtp v2.8.0 @
# 24b3bf8f19b6f5ab4cd2bcceb4f4064efca86fd5).
#
# libSRTP is built from the local source tree (build/004-deps/libsrtp-src)
# using upstream add_subdirectory, statically, with ENABLE_OPENSSL=ON and
# LIBSRTP_TEST_APPS=OFF.  No system installation; no brew; no patching.
#
# CMake minimum 3.21.  WGTW code is C++20; libSRTP uses its own C standard (C99).
# Debug and ASan/UBSan configurations instrument both WGTW code and the locally
# built libSRTP C sources.  System OpenSSL is NOT sanitizer-instrumented.
#
# The libSRTP source path defaults to build/004-deps/libsrtp-src relative to
# the repository root and is verified at configure time.

cmake_minimum_required(VERSION 3.21)
project(WGTWMediaSessionProbe LANGUAGES CXX C)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# libSRTP uses its own C standard (C99); do not force C++20 on it.
set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS ON)

include(CTest)

option(WGTW_ENABLE_SANITIZERS "Enable AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
option(WGTW_MEDIA_BUILD_PROBE "Build MediaSession probe executable and tests" ON)

# ---------------------------------------------------------------------------
# Dependency locations
# ---------------------------------------------------------------------------

# Repository root: tools/media_session_probe/CMakeLists.txt -> ../..
get_filename_component(WGTW_REPO_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)

# Default libSRTP source path: build/004-deps/libsrtp-src relative to repo root.
set(WGTW_LIBSRTP_SRC "${WGTW_REPO_ROOT}/build/004-deps/libsrtp-src"
    CACHE PATH "Pinned libSRTP source tree (cisco/libsrtp v2.8.0)")

if(NOT EXISTS "${WGTW_LIBSRTP_SRC}/CMakeLists.txt")
    message(FATAL_ERROR
        "libSRTP source not found at ${WGTW_LIBSRTP_SRC}.\n"
        "Fetch cisco/libsrtp into build/004-deps/libsrtp-src and check out "
        "24b3bf8f19b6f5ab4cd2bcceb4f4064efca86fd5 (v2.8.0).")
endif()

# Verify the exact source revision.
find_package(Git REQUIRED)
execute_process(COMMAND "${GIT_EXECUTABLE}" -C "${WGTW_LIBSRTP_SRC}" rev-parse HEAD
    OUTPUT_VARIABLE LIBSRTP_REVISION OUTPUT_STRIP_TRAILING_WHITESPACE
    RESULT_VARIABLE LIBSRTP_REVISION_RESULT)
if(NOT LIBSRTP_REVISION_RESULT EQUAL 0 OR
   NOT LIBSRTP_REVISION STREQUAL "24b3bf8f19b6f5ab4cd2bcceb4f4064efca86fd5")
    message(FATAL_ERROR
        "libSRTP source must match reviewed pin 24b3bf8f19b6f5ab4cd2bcceb4f4064efca86fd5 "
        "(v2.8.0); found ${LIBSRTP_REVISION}")
endif()

execute_process(COMMAND "${GIT_EXECUTABLE}" -C "${WGTW_LIBSRTP_SRC}" status --porcelain --untracked-files=all
    OUTPUT_VARIABLE LIBSRTP_DIRTY RESULT_VARIABLE LIBSRTP_STATUS)
if(NOT LIBSRTP_STATUS EQUAL 0 OR NOT LIBSRTP_DIRTY STREQUAL "")
    message(FATAL_ERROR "libSRTP source must be clean, including staged/untracked changes")
endif()

message(STATUS "libSRTP source: ${WGTW_LIBSRTP_SRC} (${LIBSRTP_REVISION})")

# ---------------------------------------------------------------------------
# OpenSSL: Debian 3.5 LTS or the reviewed local 3.6 build; exclude OpenSSL 4.
# ---------------------------------------------------------------------------

if(APPLE AND NOT DEFINED OPENSSL_ROOT_DIR AND
   EXISTS "/opt/homebrew/opt/openssl@3/include/openssl/ssl.h")
    set(OPENSSL_ROOT_DIR "/opt/homebrew/opt/openssl@3" CACHE PATH "OpenSSL root directory")
endif()
find_package(OpenSSL 3.5 REQUIRED)
message(STATUS "OpenSSL: ${OPENSSL_VERSION} (${OPENSSL_ROOT_DIR})")

# Confirm we are not accidentally using OpenSSL 4.
if(OPENSSL_VERSION VERSION_GREATER_EQUAL 4.0)
    message(FATAL_ERROR
        "OpenSSL 4 selected at ${OPENSSL_ROOT_DIR}; OpenSSL >=3.5 and <4 required")
endif()

find_package(Threads REQUIRED)

# ---------------------------------------------------------------------------
# Build libSRTP from local source via upstream add_subdirectory.
#
# Static build, ENABLE_OPENSSL=ON, LIBSRTP_TEST_APPS=OFF, logging disabled.
# Sanitizer flags propagate to libSRTP C sources when WGTW_ENABLE_SANITIZERS
# is ON.  System OpenSSL is not sanitizer-instrumented (noted in evidence).
# ---------------------------------------------------------------------------

set(LIBSRTP_BUILD_DIR "${CMAKE_BINARY_DIR}/libsrtp-build"
    CACHE PATH "libSRTP build subdirectory")

set(ENABLE_OPENSSL ON CACHE BOOL "Use OpenSSL crypto engine in libSRTP" FORCE)
set(LIBSRTP_TEST_APPS OFF CACHE BOOL "Do not build libSRTP test apps" FORCE)
set(ENABLE_DEBUG_LOGGING OFF CACHE BOOL "Disable libSRTP debug logging" FORCE)
set(ERR_REPORTING_STDOUT OFF CACHE BOOL "Disable libSRTP stdout reporting" FORCE)
set(BUILD_SHARED_LIBS OFF CACHE BOOL "Static libSRTP build" FORCE)

if(WGTW_ENABLE_SANITIZERS)
    set(ENABLE_SANITIZE_ADDR ON CACHE BOOL "Enable address sanitize in libSRTP" FORCE)
    set(ENABLE_SANITIZE_UNDEF ON CACHE BOOL "Enable undefined sanitize in libSRTP" FORCE)
    set(ENABLE_SANITIZE_LEAK OFF CACHE BOOL "Disable leak sanitize" FORCE)
else()
    set(ENABLE_SANITIZE_ADDR OFF CACHE BOOL "" FORCE)
    set(ENABLE_SANITIZE_UNDEF OFF CACHE BOOL "" FORCE)
    set(ENABLE_SANITIZE_LEAK OFF CACHE BOOL "" FORCE)
endif()

add_subdirectory("${WGTW_LIBSRTP_SRC}" "${LIBSRTP_BUILD_DIR}")

# ---------------------------------------------------------------------------
# Warning/sanitizer helper applied to WGTW-authored targets only.
# ---------------------------------------------------------------------------

function(apply_warnings_and_sanitizers target)
    target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic)
    if(WGTW_ENABLE_SANITIZERS)
        target_compile_options(${target} PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
        target_link_options(${target} PRIVATE -fsanitize=address,undefined)
    endif()
endfunction()

# ---------------------------------------------------------------------------
# MediaSession test executable
# ---------------------------------------------------------------------------

if(WGTW_MEDIA_BUILD_PROBE)
add_executable(media_session_test
    media_session_test.cpp
    test_identity.cpp
    "${WGTW_REPO_ROOT}/src/media/media_session.cpp"
    "${WGTW_REPO_ROOT}/src/rtp/rtp_header.cpp"
)

target_include_directories(media_session_test PRIVATE
    "${WGTW_REPO_ROOT}/src"
    "${WGTW_LIBSRTP_SRC}/include"
    "${WGTW_LIBSRTP_SRC}/crypto/include"
    ${OPENSSL_INCLUDE_DIR}
)

target_link_libraries(media_session_test PRIVATE
    libSRTP::srtp2
    OpenSSL::SSL
    OpenSSL::Crypto
    Threads::Threads
)

apply_warnings_and_sanitizers(media_session_test)
target_compile_features(media_session_test PRIVATE cxx_std_20)

# Independent outcomes keep one negative case from hiding another failure.
foreach(scenario happy reusable_packets identity profile media rekey timing final_flight late_handshake ready_deadline dtls_app_close bounded_input lifetime)
    add_test(NAME media_${scenario} COMMAND media_session_test ${scenario})
    set_tests_properties(media_${scenario} PROPERTIES TIMEOUT 60)
endforeach()
endif()
