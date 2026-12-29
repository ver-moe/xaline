cmake_minimum_required(VERSION 3.20)
project(xaline VERSION 0.2.0 LANGUAGES C CXX)

option(XALINE_PORTABLE_LINUX "Link libstdc++/libgcc statically and embed $ORIGIN RPATH for portable Linux releases" OFF)
option(XALINE_STATIC_LINUX "Build a fully static Linux executable (musl) with zero runtime shared library dependencies" OFF)
option(XALINE_ENABLE_LTO "Enable Link-Time Optimization (IPO/LTO) in Release builds" ON)
option(XALINE_USE_MIMALLOC "Link mimalloc when available (auto-disabled for static musl and sanitizers)" ON)
option(XALINE_WARNINGS_AS_ERRORS "Treat compiler warnings as errors (/WX or -Werror)" OFF)
option(XALINE_BUILD_FUZZER "Build optional LibFuzzer parser harness (Clang only)" OFF)
set(XALINE_SANITIZERS "" CACHE STRING "Semicolon-separated sanitizers for GCC/Clang (e.g. address;undefined or thread)")

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_C_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib)
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib)

if(XALINE_STATIC_LINUX AND UNIX AND NOT APPLE)
    set(CMAKE_FIND_LIBRARY_SUFFIXES ".a")
    set(OPENSSL_USE_STATIC_LIBS ON)
endif()

find_package(OpenSSL REQUIRED)

# SQLite3: support both vcpkg (unofficial-sqlite3) and system SQLite3 (Linux/macOS)
find_package(unofficial-sqlite3 CONFIG QUIET)
if(TARGET unofficial::sqlite3::sqlite3)
    set(XALINE_SQLITE_TARGET unofficial::sqlite3::sqlite3)
else()
    find_package(SQLite3 REQUIRED)
    set(XALINE_SQLITE_TARGET SQLite::SQLite3)
endif()

# yyjson: support both CMake config package (vcpkg / Ubuntu libyyjson-dev) and pkg-config
find_package(yyjson CONFIG QUIET)
if(TARGET yyjson::yyjson)
    set(XALINE_YYJSON_TARGET yyjson::yyjson)
else()
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(YYJSON REQUIRED IMPORTED_TARGET yyjson)
    set(XALINE_YYJSON_TARGET PkgConfig::YYJSON)
endif()

# mimalloc: optional on minimal distros; skipped on static musl, sanitizer, and fuzzer builds
set(XALINE_MIMALLOC_TARGET "")
if(XALINE_USE_MIMALLOC AND NOT XALINE_STATIC_LINUX AND NOT XALINE_SANITIZERS AND NOT XALINE_BUILD_FUZZER)
    find_package(mimalloc CONFIG QUIET)
    if(TARGET mimalloc-static)
        set(XALINE_MIMALLOC_TARGET mimalloc-static)
    elseif(TARGET mimalloc)
        set(XALINE_MIMALLOC_TARGET mimalloc)
    endif()
endif()

set(BUILD_MD2HTML_EXECUTABLE OFF CACHE BOOL "" FORCE)
set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
# EXCLUDE_FROM_ALL avoids building unused md4c-html / entity.c (349 KiB) on every build
add_subdirectory(external/md4c EXCLUDE_FROM_ALL)
add_subdirectory(external)

add_library(xaline-common INTERFACE)

if(MSVC)
    target_compile_options(xaline-common INTERFACE
        /utf-8
        /Zc:__cplusplus
        /W4
        $<$<BOOL:${XALINE_WARNINGS_AS_ERRORS}>:/WX>
        $<$<CONFIG:Release>:/Gw>
        $<$<CONFIG:Release>:/Gy>
    )
    if(CMAKE_CXX_COMPILER_ID STREQUAL "MSVC")
        target_compile_options(xaline-common INTERFACE /Zc:preprocessor /external:W0)
    endif()
    target_compile_definitions(xaline-common INTERFACE
        NOMINMAX
        WIN32_LEAN_AND_MEAN
        _CRT_SECURE_NO_WARNINGS
        _WIN32_WINNT=0x0A00
    )
    target_link_libraries(xaline-common INTERFACE
        ws2_32 Mswsock Crypt32 ntdll
    )
else()
    target_compile_options(xaline-common INTERFACE
        -Wall
        -Wextra
        -Wshadow
        -Wno-unused-parameter
        $<$<BOOL:${XALINE_WARNINGS_AS_ERRORS}>:-Werror>
        $<$<CONFIG:Debug>:-D_GLIBCXX_ASSERTIONS>
        $<$<CONFIG:Release>:-ffunction-sections>
        $<$<CONFIG:Release>:-fdata-sections>
        $<$<CONFIG:Release>:-fvisibility=hidden>
    )
    if(XALINE_SANITIZERS)
        string(REPLACE ";" "," XALINE_SAN_FLAGS "${XALINE_SANITIZERS}")
        target_compile_options(xaline-common INTERFACE
            "-fsanitize=${XALINE_SAN_FLAGS}"
            -fno-omit-frame-pointer
            -D_GLIBCXX_ASSERTIONS
        )
        # GCC 15 libstdc++ <regex> emits false-positive -Wmaybe-uninitialized inside std::function under ASan
        if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
            target_compile_options(xaline-common INTERFACE -Wno-error=maybe-uninitialized)
        endif()
        target_link_options(xaline-common INTERFACE "-fsanitize=${XALINE_SAN_FLAGS}")
    elseif(XALINE_BUILD_FUZZER AND CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        target_compile_options(xaline-common INTERFACE
            -fsanitize=fuzzer-no-link,address,undefined
            -fno-omit-frame-pointer
        )
        target_link_options(xaline-common INTERFACE
            -fsanitize=address,undefined
        )
    endif()
    if(WIN32)
        target_compile_definitions(xaline-common INTERFACE
            NOMINMAX
            WIN32_LEAN_AND_MEAN
            _WIN32_WINNT=0x0A00
        )
        target_link_libraries(xaline-common INTERFACE
            ws2_32 mswsock crypt32 ntdll
        )
    else()
        find_package(Threads REQUIRED)
        target_link_libraries(xaline-common INTERFACE Threads::Threads)
    endif()
endif()

if(CMAKE_CXX_COMPILER_ID MATCHES "Clang" AND MSVC)
    target_compile_options(xaline-common INTERFACE
        -Wno-unused-function
    )
endif()

if(XALINE_MIMALLOC_TARGET)
    target_compile_definitions(xaline-common INTERFACE XALINE_USE_MIMALLOC=1)
    target_link_libraries(xaline-common INTERFACE ${XALINE_MIMALLOC_TARGET})
endif()

set(XALINE_VERSION_STRING "${PROJECT_VERSION}" CACHE STRING "Full SemVer version string embedded in binary (e.g. 0.2.0-preview.1)")

if(WIN32)
    set(XALINE_BUILD_FLAVOR "windows")
elseif(XALINE_STATIC_LINUX)
    set(XALINE_BUILD_FLAVOR "linux-musl")
else()
    set(XALINE_BUILD_FLAVOR "ubuntu")
endif()

target_compile_definitions(xaline-common INTERFACE
    XALINE_VERSION="${XALINE_VERSION_STRING}"
    XALINE_BUILD_FLAVOR="${XALINE_BUILD_FLAVOR}"
)

target_link_libraries(xaline-common INTERFACE
    OpenSSL::SSL
    OpenSSL::Crypto
    ${XALINE_SQLITE_TARGET}
    ${XALINE_YYJSON_TARGET}
    md4c
    picohttpparser
)

target_include_directories(xaline-common INTERFACE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_include_directories(xaline-common SYSTEM INTERFACE
    ${CMAKE_CURRENT_SOURCE_DIR}/external/md4c/src
    ${CMAKE_CURRENT_SOURCE_DIR}/external/picohttpparser
)

set(XALINE_CORE_SOURCES
    src/config/Config.cpp
    src/util/StringUtil.cpp
    src/util/Crypto.cpp
    src/util/Gzip.cpp
    src/util/Sandbox.cpp
    src/util/SelfManage.cpp
    src/util/UserAgent.cpp
    src/util/Ip2Region.cpp
    src/util/Locale.cpp
    src/markdown/MarkdownRenderer.cpp
    src/runtime/IoContext.cpp
    src/runtime/TcpSocket.cpp
    src/runtime/HttpClient.cpp
    src/http/HttpServer.cpp
    src/db/SqliteStore.cpp
    src/db/SqliteCommentRepo.cpp
    src/db/SqliteCounterRepo.cpp
    src/db/SqliteUserRepo.cpp
    src/db/SqliteMigration.cpp
    src/waline/PowService.cpp
    src/waline/Anchor.cpp
    src/waline/Avatar.cpp
    src/waline/Security.cpp
    src/waline/Notify.cpp
    src/waline/Pages.cpp
    src/waline/CommentHandlers.cpp
    src/waline/CounterHandlers.cpp
    src/waline/UserAuthHandlers.cpp
    src/waline/DbHandlers.cpp
    src/waline/WalineService.cpp
)

add_library(xaline-core STATIC ${XALINE_CORE_SOURCES})
target_link_libraries(xaline-core PUBLIC xaline-common)

add_executable(xaline src/main.cpp)
target_link_libraries(xaline PRIVATE xaline-core)

if(MSVC)
    target_link_options(xaline PRIVATE
        $<$<CONFIG:Release>:LINKER:/OPT:REF>
        $<$<CONFIG:Release>:LINKER:/OPT:ICF>
    )
elseif(UNIX AND NOT APPLE)
    target_link_options(xaline PRIVATE
        $<$<CONFIG:Release>:-Wl,--gc-sections>
    )
endif()

# Enable Release LTO globally (skip clang-cl + MSVC link.exe and sanitizer builds)
if(XALINE_ENABLE_LTO AND NOT XALINE_SANITIZERS AND NOT (CMAKE_CXX_COMPILER_ID MATCHES "Clang" AND MSVC))
    include(CheckIPOSupported)
    check_ipo_supported(RESULT XALINE_IPO_SUPPORTED OUTPUT XALINE_IPO_ERR)
    if(XALINE_IPO_SUPPORTED)
        set(CMAKE_INTERPROCEDURAL_OPTIMIZATION_RELEASE TRUE)
    else()
        message(STATUS "xaline: IPO/LTO not supported on this toolchain (${XALINE_IPO_ERR}); skipping")
    endif()
endif()

if(XALINE_STATIC_LINUX AND UNIX AND NOT APPLE)
    target_link_options(xaline-common INTERFACE -static -Wl,--gc-sections)
elseif(XALINE_PORTABLE_LINUX AND UNIX AND NOT APPLE)
    target_link_options(xaline PRIVATE
        -static-libstdc++
        -static-libgcc
    )
    set_target_properties(xaline PROPERTIES
        BUILD_WITH_INSTALL_RPATH ON
        INSTALL_RPATH "\$ORIGIN/../lib/xaline:\$ORIGIN/lib"
    )
endif()

include(GNUInstallDirs)
if(MSVC)
    install(FILES $<TARGET_PDB_FILE:xaline> DESTINATION "${CMAKE_INSTALL_BINDIR}" COMPONENT xaline OPTIONAL)
endif()
install(TARGETS xaline
    RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
    COMPONENT xaline
)

enable_testing()
add_subdirectory(test)
