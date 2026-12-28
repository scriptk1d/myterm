# MIT AND LicenseRef-MITNC-1.0
# Copyright (c) 2026 scriptk1d
#
# Reusable LLVM/Clang cross-compilation toolchain for myterm/mydesk-c.
# Example:
#   cmake -B build-arm64 -DCMAKE_TOOLCHAIN_FILE=cmake/clang-cross.cmake \
#         -DMYDESK_TARGET_TRIPLE=aarch64-linux-gnu

if(NOT DEFINED MYDESK_TARGET_TRIPLE OR MYDESK_TARGET_TRIPLE STREQUAL "")
    message(FATAL_ERROR "Define -DMYDESK_TARGET_TRIPLE=<triple> (e.g. aarch64-linux-gnu, riscv64-linux-gnu, x86_64-w64-mingw32)")
endif()

if(MYDESK_TARGET_TRIPLE MATCHES "mingw32|windows")
    set(CMAKE_SYSTEM_NAME Windows)
elseif(MYDESK_TARGET_TRIPLE MATCHES "darwin|apple")
    set(CMAKE_SYSTEM_NAME Darwin)
else()
    set(CMAKE_SYSTEM_NAME Linux)
endif()

if(MYDESK_TARGET_TRIPLE MATCHES "^(aarch64|arm64)")
    set(CMAKE_SYSTEM_PROCESSOR aarch64)
elseif(MYDESK_TARGET_TRIPLE MATCHES "^arm")
    set(CMAKE_SYSTEM_PROCESSOR arm)
elseif(MYDESK_TARGET_TRIPLE MATCHES "^riscv64")
    set(CMAKE_SYSTEM_PROCESSOR riscv64)
elseif(MYDESK_TARGET_TRIPLE MATCHES "^mipsel")
    set(CMAKE_SYSTEM_PROCESSOR mipsel)
else()
    set(CMAKE_SYSTEM_PROCESSOR x86_64)
endif()

set(CMAKE_C_COMPILER clang)
set(CMAKE_C_COMPILER_TARGET "${MYDESK_TARGET_TRIPLE}")
set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)

if(DEFINED MYDESK_SYSROOT AND NOT MYDESK_SYSROOT STREQUAL "")
    set(CMAKE_SYSROOT "${MYDESK_SYSROOT}")
endif()

if(MYDESK_USE_LLD)
    set(CMAKE_EXE_LINKER_FLAGS_INIT "-fuse-ld=lld")
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Windows")
    find_program(_MYDESK_MINGW_GCC NAMES "${MYDESK_TARGET_TRIPLE}-gcc" "x86_64-w64-mingw32-gcc")
    if(_MYDESK_MINGW_GCC)
        execute_process(
            COMMAND "${_MYDESK_MINGW_GCC}" -print-libgcc-file-name
            OUTPUT_VARIABLE _MYDESK_LIBGCC_PATH
            OUTPUT_STRIP_TRAILING_WHITESPACE
            ERROR_QUIET
        )
        if(_MYDESK_LIBGCC_PATH)
            get_filename_component(_MYDESK_LIBGCC_DIR "${_MYDESK_LIBGCC_PATH}" DIRECTORY)
            string(APPEND CMAKE_EXE_LINKER_FLAGS_INIT " -L\"${_MYDESK_LIBGCC_DIR}\"")
        endif()
    endif()
endif()
