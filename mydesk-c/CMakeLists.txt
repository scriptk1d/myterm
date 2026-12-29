# SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
# Copyright (c) 2026 scriptk1d

cmake_minimum_required(VERSION 3.16)
project(mydeskd VERSION 2.4.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

option(MYDESK_BUILD_TESTS "Build mydesk-c unit test binaries" ON)

set(MYDESK_LIB_SRCS
    src/mydesk_plat.c
    src/mydesk_plat_posix.c
    src/mydesk_plat_win32.c
    src/mydesk_crypto.c
    src/mydesk_json.c
    src/mydesk_relay.c
    src/mydesk_codec.c
    src/mydesk_os_backend.c
    src/mydesk_os_backend_linux.c
    src/mydesk_os_backend_darwin.c
    src/mydesk_os_backend_win32.c
    src/mydesk_os_backend_stub.c
    src/mydesk_host.c
    src/mydesk_host_plat_posix.c
    src/mydesk_host_plat_win32.c
)

add_library(mydesk_core STATIC ${MYDESK_LIB_SRCS})
target_include_directories(mydesk_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)

if(MSVC)
    target_compile_options(mydesk_core PUBLIC /W4 /WX)
else()
    target_compile_options(mydesk_core PUBLIC -O2 -Wall -Wextra -Werror)
    if(CMAKE_C_COMPILER_ID MATCHES "Clang" AND MINGW)
        target_compile_options(mydesk_core PUBLIC -Wno-pragma-pack)
    endif()
endif()

if(WIN32)
    target_link_libraries(mydesk_core PUBLIC ws2_32 gdi32 user32 bcrypt)
else()
    find_package(Threads REQUIRED)
    target_link_libraries(mydesk_core PUBLIC Threads::Threads)
endif()

add_executable(mydeskd src/main.c)
target_link_libraries(mydeskd PRIVATE mydesk_core)

if(MYDESK_BUILD_TESTS AND NOT CMAKE_CROSSCOMPILING)
    enable_testing()
    add_executable(test_crypto_and_plat tests/test_crypto_and_plat.c)
    target_link_libraries(test_crypto_and_plat PRIVATE mydesk_core)
    add_test(NAME test_crypto_and_plat COMMAND test_crypto_and_plat)

    add_executable(test_relay tests/test_relay.c)
    target_link_libraries(test_relay PRIVATE mydesk_core)
    add_test(NAME test_relay COMMAND test_relay)

    add_executable(test_track3 tests/test_track3.c)
    target_link_libraries(test_track3 PRIVATE mydesk_core)
    add_test(NAME test_track3 COMMAND test_track3)
endif()
