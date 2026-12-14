# WGTW: Local media + TURN integration probe parent build.
#
# This CMake project reuses the existing probe directories as subdirectories
# with WGTW_RETURN_BUILD_PROBES and WGTW_MEDIA_BUILD_PROBE set OFF.
# The actual integration probe executable and tests are built here.

cmake_minimum_required(VERSION 3.21)
project(WGTWLocalMediaTurnProbe LANGUAGES CXX C)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# libSRTP uses its own C standard (C99)
set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS ON)

include(CTest)

option(WGTW_ENABLE_SANITIZERS "Enable AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
option(WGTW_LOCAL_MEDIA_TURN_BUILD_PROBE "Build local media TURN probe executable and tests" ON)

# Find OpenSSL in parent scope (needed for target_link_libraries)
if(APPLE AND NOT DEFINED OPENSSL_ROOT_DIR AND
   EXISTS "/opt/homebrew/opt/openssl@3/include/openssl/ssl.h")
    set(OPENSSL_ROOT_DIR "/opt/homebrew/opt/openssl@3" CACHE PATH "OpenSSL root directory")
endif()
find_package(OpenSSL 3.5 REQUIRED)

find_package(Threads REQUIRED)

# ---------------------------------------------------------------------------
# Include existing probe directories as subdirectories with their probe
# executable/test registration disabled (they provide dependency targets only).
# ---------------------------------------------------------------------------

# Set options OFF before including subdirectories
set(WGTW_RETURN_BUILD_PROBES OFF CACHE BOOL "" FORCE)
set(WGTW_MEDIA_BUILD_PROBE OFF CACHE BOOL "" FORCE)

# reTurn probe directory provides: wgtw_resipares, wgtw_rutil, wgtw_return_common, wgtw_return_client
add_subdirectory("${CMAKE_CURRENT_SOURCE_DIR}/../../tools/return_build_probe"
                 "${CMAKE_BINARY_DIR}/return_build_probe")

# MediaSession probe directory provides: wgtw_test_identity, libSRTP
add_subdirectory("${CMAKE_CURRENT_SOURCE_DIR}/../../tools/media_session_probe"
                 "${CMAKE_BINARY_DIR}/media_session_probe")

# Create wgtw_media library from MediaSession and RTP sources
add_library(wgtw_media STATIC
    "${CMAKE_CURRENT_SOURCE_DIR}/../../src/media/media_session.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/../../src/rtp/rtp_header.cpp"
)
target_include_directories(wgtw_media PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}/../../src"
    "${WGTW_LIBSRTP_SRC}/include"
    "${WGTW_LIBSRTP_SRC}/crypto/include"
    ${OPENSSL_INCLUDE_DIR}
)
target_link_libraries(wgtw_media PUBLIC
    libSRTP::srtp2
    OpenSSL::SSL
    OpenSSL::Crypto
    Threads::Threads
)
target_compile_options(wgtw_media PRIVATE -Wall -Wextra -Wpedantic)
if(WGTW_ENABLE_SANITIZERS)
    target_compile_options(wgtw_media PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
    target_link_options(wgtw_media PRIVATE -fsanitize=address,undefined)
endif()
target_compile_features(wgtw_media PRIVATE cxx_std_20)

# Create wgtw_test_identity library from test_identity.cpp
add_library(wgtw_test_identity STATIC
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tools/media_session_probe/test_identity.cpp"
)
target_include_directories(wgtw_test_identity PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tools/media_session_probe"
    ${OPENSSL_INCLUDE_DIR}
)
target_link_libraries(wgtw_test_identity PUBLIC
    OpenSSL::SSL
    OpenSSL::Crypto
)
target_compile_options(wgtw_test_identity PRIVATE -Wall -Wextra -Wpedantic)
if(WGTW_ENABLE_SANITIZERS)
    target_compile_options(wgtw_test_identity PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
    target_link_options(wgtw_test_identity PRIVATE -fsanitize=address,undefined)
endif()
target_compile_features(wgtw_test_identity PRIVATE cxx_std_20)

# ---------------------------------------------------------------------------
# Now define the integration test executable using the dependency targets
# from the subdirectories above.
# ---------------------------------------------------------------------------

# TurnTransport adapter (WGTW-authored, warning-checked)
add_library(wgtw_turn_transport STATIC
    "${CMAKE_CURRENT_SOURCE_DIR}/../../src/turn/turn_transport.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/../../src/turn/turn_ingress.cpp"
)
target_include_directories(wgtw_turn_transport PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}/../../src"
    ${RETURN_SOURCE_DIR}
    ${ASIO_INCLUDE_DIR}
)
target_link_libraries(wgtw_turn_transport PUBLIC
    wgtw_return_client
)
target_compile_options(wgtw_turn_transport PRIVATE -Wall -Wextra -Wpedantic)
if(WGTW_ENABLE_SANITIZERS)
    target_compile_options(wgtw_turn_transport PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
    target_link_options(wgtw_turn_transport PRIVATE -fsanitize=address,undefined)
endif()
target_compile_features(wgtw_turn_transport PRIVATE cxx_std_20)

if(WGTW_LOCAL_MEDIA_TURN_BUILD_PROBE)
# Integration test executable
add_executable(local_media_turn_test
    local_media_turn_test.cpp
)
target_include_directories(local_media_turn_test PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/../../src"
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tools/media_session_probe"
    ${RETURN_SOURCE_DIR}
    ${ASIO_INCLUDE_DIR}
    ${OPENSSL_INCLUDE_DIR}
)
target_link_libraries(local_media_turn_test PRIVATE
    wgtw_media
    wgtw_turn_transport
    wgtw_test_identity
    libSRTP::srtp2
    OpenSSL::SSL
    OpenSSL::Crypto
    Threads::Threads
)
target_compile_options(local_media_turn_test PRIVATE -Wall -Wextra -Wpedantic)
if(WGTW_ENABLE_SANITIZERS)
    target_compile_options(local_media_turn_test PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
    target_link_options(local_media_turn_test PRIVATE -fsanitize=address,undefined)
endif()
target_compile_features(local_media_turn_test PRIVATE cxx_std_20)

# ---------------------------------------------------------------------------
# CTest cases
# ---------------------------------------------------------------------------

enable_testing()

# A. Full authenticated handshake through coturn; exact payloads; manual refresh
add_test(NAME media_turn_full_handshake
    COMMAND ${CMAKE_COMMAND} -E env
    ${CMAKE_CURRENT_SOURCE_DIR}/run_local_test.py
    --build-dir ${CMAKE_BINARY_DIR}
    --test full_handshake)
set_tests_properties(media_turn_full_handshake PROPERTIES TIMEOUT 120)

# B. Wrong TURN password
add_test(NAME media_turn_wrong_password
    COMMAND ${CMAKE_COMMAND} -E env
    ${CMAKE_CURRENT_SOURCE_DIR}/run_local_test.py
    --build-dir ${CMAKE_BINARY_DIR}
    --test wrong_password
    --user wgtw-probe-user
    --pass wrong-probe-pass
    --expect-probe-failure)
set_tests_properties(media_turn_wrong_password PROPERTIES TIMEOUT 120)

# C. Wrong server pin
add_test(NAME media_turn_wrong_server_pin
    COMMAND ${CMAKE_COMMAND} -E env
    ${CMAKE_CURRENT_SOURCE_DIR}/run_local_test.py
    --build-dir ${CMAKE_BINARY_DIR}
    --test wrong_server_pin)
set_tests_properties(media_turn_wrong_server_pin PROPERTIES TIMEOUT 120)

# C. Wrong client pin
add_test(NAME media_turn_wrong_client_pin
    COMMAND ${CMAKE_COMMAND} -E env
    ${CMAKE_CURRENT_SOURCE_DIR}/run_local_test.py
    --build-dir ${CMAKE_BINARY_DIR}
    --test wrong_client_pin)
set_tests_properties(media_turn_wrong_client_pin PROPERTIES TIMEOUT 120)

# D. Lost final flight
add_test(NAME media_turn_lost_final_flight
    COMMAND ${CMAKE_COMMAND} -E env
    ${CMAKE_CURRENT_SOURCE_DIR}/run_local_test.py
    --build-dir ${CMAKE_BINARY_DIR}
    --test lost_final_flight)
set_tests_properties(media_turn_lost_final_flight PROPERTIES TIMEOUT 120)

# E. Untrusted traffic (tampered + replay + unknown peer)
add_test(NAME media_turn_untrusted_traffic
    COMMAND ${CMAKE_COMMAND} -E env
    ${CMAKE_CURRENT_SOURCE_DIR}/run_local_test.py
    --build-dir ${CMAKE_BINARY_DIR}
    --test untrusted_traffic)
set_tests_properties(media_turn_untrusted_traffic PROPERTIES TIMEOUT 120)

# F. Admission and backpressure
add_test(NAME media_turn_admission_backpressure
    COMMAND ${CMAKE_COMMAND} -E env
    ${CMAKE_CURRENT_SOURCE_DIR}/run_local_test.py
    --build-dir ${CMAKE_BINARY_DIR}
    --test admission_backpressure)
set_tests_properties(media_turn_admission_backpressure PROPERTIES TIMEOUT 120)

# G. Shutdown during handshake and with send pending
add_test(NAME media_turn_shutdown
    COMMAND ${CMAKE_COMMAND} -E env
    ${CMAKE_CURRENT_SOURCE_DIR}/run_local_test.py
    --build-dir ${CMAKE_BINARY_DIR}
    --test shutdown)
set_tests_properties(media_turn_shutdown PROPERTIES TIMEOUT 120)

# Self-test for the fixture runner
add_test(NAME local_media_turn_harness_checks
    COMMAND ${CMAKE_COMMAND} -E env
    ${CMAKE_CURRENT_SOURCE_DIR}/run_local_test.py
    --build-dir ${CMAKE_BINARY_DIR} --self-test)
set_tests_properties(local_media_turn_harness_checks PROPERTIES TIMEOUT 30)

endif()
