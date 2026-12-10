cmake_minimum_required(VERSION 3.20)
# C is needed for the vendored Dilithium reference sources.
project(Aurelia VERSION 0.1.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(AURELIA_BUILD_TESTS "Build unit and fuzz harnesses" ON)
option(AURELIA_SANITIZERS "Enable ASan/UBSan where supported" OFF)
option(AURELIA_FAULT_INJECT "Compile test-only storage fault-injection hooks (env-gated crash/write-failure points)" OFF)

if(MSVC)
    add_compile_options(/W4 /permissive-)
else()
    add_compile_options(-Wall -Wextra -Wpedantic)
    # Reproducible builds: strip absolute source/build paths from debug info
    # and __FILE__ expansions so identical sources produce identical binaries
    # regardless of checkout or build directory.
    add_compile_options(-ffile-prefix-map=${CMAKE_SOURCE_DIR}=. -ffile-prefix-map=${CMAKE_BINARY_DIR}=.)
endif()

if(AURELIA_SANITIZERS AND NOT MSVC)
    add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
    add_link_options(-fsanitize=address,undefined)
endif()

add_subdirectory(src)

if(AURELIA_BUILD_TESTS)
    enable_testing()
    add_subdirectory(test)
endif()
