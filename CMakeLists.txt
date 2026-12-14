cmake_minimum_required(VERSION 3.20)
project(WGTW LANGUAGES CXX)

include(FetchContent)

FetchContent_Declare(
    asio
    GIT_REPOSITORY https://github.com/chriskohlhoff/asio.git
    GIT_TAG asio-1-38-2
    GIT_SHALLOW TRUE
)
FetchContent_MakeAvailable(asio)

find_package(Threads REQUIRED)

include(CTest)

option(WGTW_ENABLE_SANITIZERS "Enable AddressSanitizer and UndefinedBehaviorSanitizer" OFF)

add_executable(
    wgtw
    src/main.cpp
    src/udp/udp_bridge.cpp
    src/rtp/rtp_header.cpp
)

add_executable(
    wgtw_udp_bridge_test
    tests/udp_bridge_test.cpp
    src/udp/udp_bridge.cpp
    src/rtp/rtp_header.cpp
)

target_include_directories(
    wgtw PRIVATE
    ${asio_SOURCE_DIR}/asio/include
)

target_include_directories(
    wgtw_udp_bridge_test PRIVATE
    ${asio_SOURCE_DIR}/asio/include
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)

target_compile_definitions(wgtw PRIVATE ASIO_STANDALONE)
target_compile_definitions(wgtw_udp_bridge_test PRIVATE ASIO_STANDALONE)

target_compile_features(wgtw PRIVATE cxx_std_20)
target_compile_features(wgtw_udp_bridge_test PRIVATE cxx_std_20)

target_compile_options(wgtw PRIVATE -Wall -Wextra -Wpedantic)
target_compile_options(wgtw_udp_bridge_test PRIVATE -Wall -Wextra -Wpedantic)

if(WGTW_ENABLE_SANITIZERS)
    target_compile_options(wgtw PRIVATE -fsanitize=address,undefined)
    target_compile_options(wgtw_udp_bridge_test PRIVATE -fsanitize=address,undefined)
    target_link_options(wgtw PRIVATE -fsanitize=address,undefined)
    target_link_options(wgtw_udp_bridge_test PRIVATE -fsanitize=address,undefined)
endif()

target_link_libraries(wgtw PRIVATE Threads::Threads)
target_link_libraries(wgtw_udp_bridge_test PRIVATE Threads::Threads)

add_test(NAME wgtw_udp_bridge_test COMMAND wgtw_udp_bridge_test)
