file(GLOB_RECURSE AURELIA_CORE_SOURCES CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/*.cpp")
list(FILTER AURELIA_CORE_SOURCES EXCLUDE REGEX ".*/libsodium/.*")
list(REMOVE_ITEM AURELIA_CORE_SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/main.cpp")
list(REMOVE_ITEM AURELIA_CORE_SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/init.cpp")

file(GLOB AURELIA_DILITHIUM_C CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/crypto/third_party/dilithium/ref/*.c")
list(APPEND AURELIA_CORE_SOURCES ${AURELIA_DILITHIUM_C})

add_library(aurelia_core STATIC ${AURELIA_CORE_SOURCES})
target_include_directories(aurelia_core
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}
        ${CMAKE_CURRENT_SOURCE_DIR}/libsodium/include
        ${CMAKE_CURRENT_SOURCE_DIR}/crypto/third_party/dilithium/ref
)
target_compile_definitions(aurelia_core PRIVATE DILITHIUM_MODE=3)
if(AURELIA_FAULT_INJECT)
    target_compile_definitions(aurelia_core PRIVATE AURELIA_FAULT_INJECT=1)
endif()

set(AURELIA_SODIUM_IMPORT_LIB "${CMAKE_CURRENT_SOURCE_DIR}/libsodium/libsodium.dll.a")
# The vendored .dll.a is a Windows (PE/COFF) import library for the vendored
# libsodium.dll. It must never enter a non-Windows link: on Linux the linker
# rejects its objects outright. Only select it on WIN32; other platforms use
# the system libsodium (pkg-config / -lsodium) below.
if(WIN32 AND EXISTS "${AURELIA_SODIUM_IMPORT_LIB}")
    target_link_libraries(aurelia_core PRIVATE "${AURELIA_SODIUM_IMPORT_LIB}")
else()
    find_package(PkgConfig QUIET)
    if(PkgConfig_FOUND)
        pkg_check_modules(SODIUM QUIET libsodium)
        if(SODIUM_FOUND)
            target_link_libraries(aurelia_core PRIVATE ${SODIUM_LIBRARIES})
            target_include_directories(aurelia_core PRIVATE ${SODIUM_INCLUDE_DIRS})
        endif()
    endif()
    if(NOT TARGET SODIUM::sodium)
        target_link_libraries(aurelia_core PRIVATE sodium)
    endif()
endif()

if(WIN32)
    target_link_libraries(aurelia_core PUBLIC ws2_32)
endif()

# F75: GPU miner loads OpenCL at runtime (dlopen on Linux, no link-time
# dependency on an OpenCL SDK — the driver runtime is enough).
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    target_link_libraries(aurelia_core PRIVATE ${CMAKE_DL_LIBS})
endif()

# OpenSSL 3.5+ (SLH-DSA, FIPS 205; TLS) and LevelDB (chainstate). Defaults point at
# the locally built prefixes under .deps/; override for other layouts.
set(AURELIA_OPENSSL_ROOT "${CMAKE_SOURCE_DIR}/.deps/openssl-install" CACHE PATH
    "OpenSSL install prefix (static libs, lib64)")
set(AURELIA_LEVELDB_ROOT "${CMAKE_SOURCE_DIR}/.deps/leveldb-install" CACHE PATH
    "LevelDB install prefix")
list(PREPEND CMAKE_PREFIX_PATH "${AURELIA_OPENSSL_ROOT}" "${AURELIA_LEVELDB_ROOT}")
set(OPENSSL_USE_STATIC_LIBS TRUE)
find_package(Threads REQUIRED)
find_package(OpenSSL 3.5 REQUIRED)
find_package(leveldb CONFIG REQUIRED)
# LevelDB exports -Werror to consumers; it must not govern how this project compiles.
set_target_properties(leveldb::leveldb PROPERTIES INTERFACE_COMPILE_OPTIONS "")
target_link_libraries(aurelia_core PUBLIC OpenSSL::SSL OpenSSL::Crypto leveldb::leveldb)

add_executable(aurelia main.cpp init.cpp)
target_link_libraries(aurelia PRIVATE aurelia_core)

set(AURELIA_SODIUM_DLL "${CMAKE_CURRENT_SOURCE_DIR}/libsodium/libsodium.dll")
if(WIN32 AND EXISTS "${AURELIA_SODIUM_DLL}")
    add_custom_command(TARGET aurelia POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${AURELIA_SODIUM_DLL}"
            "$<TARGET_FILE_DIR:aurelia>/libsodium.dll")
endif()
