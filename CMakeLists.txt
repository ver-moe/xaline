cmake_minimum_required(VERSION 3.10.0)
project(xaline VERSION 0.1.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_C_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_C_STANDARD_REQUIRED ON)

set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib)
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib)

find_package(openssl CONFIG REQUIRED)
find_package(scn CONFIG REQUIRED)
find_package(mimalloc CONFIG REQUIRED)

add_subdirectory(external/md4c)
add_subdirectory(external)

add_library(xaline-common INTERFACE)

if(MSVC)
    target_compile_options(xaline-common INTERFACE
        /utf-8
        /Zc:preprocessor
        /Zc:__cplusplus
        /W4
    )
    target_compile_definitions(xaline-common INTERFACE
        NOMINMAX
        WIN32_LEAN_AND_MEAN
    )
    target_link_libraries(xaline-common INTERFACE
        ws2_32 Mswsock synchronization
    )
else()
    target_compile_options(xaline-common INTERFACE
        -finput-charset=UTF-8
        -fexec-charset=UTF-8
        -Wall
        -Wextra
        -Wpedantic
    )
    target_link_libraries(xaline-common INTERFACE
        synchronization
    )
endif()

if(CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
    target_compile_options(xaline-common INTERFACE
        -gcodeview
    )
    target_link_options(xaline-common INTERFACE
        -Wl,--pdb=
    )
endif()

target_link_libraries(xaline-common INTERFACE $<IF:$<TARGET_EXISTS:mimalloc-static>,mimalloc-static,mimalloc>)

target_include_directories(xaline-common INTERFACE
    ${CMAKE_CURRENT_SOURCE_DIR}/external/md4c/src
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)


file(GLOB_RECURSE SRC ${CMAKE_CURRENT_SOURCE_DIR}/src/*.cpp)

add_executable(xaline ${SRC})

target_link_libraries(xaline PRIVATE
    xaline-common md4c picohttpparser OpenSSL::SSL scn::scn
)

if(MSVC)
    install(FILES $<TARGET_PDB_FILE:xaline> DESTINATION "${CMAKE_INSTALL_BINDIR}" COMPONENT xaline OPTIONAL)
endif()
install(TARGETS xaline
    RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
    COMPONENT xaline
)
add_custom_target(install-xaline
    COMMAND ${CMAKE_COMMAND} --install ${CMAKE_BINARY_DIR} --config ${CMAKE_CFG_INTDIR} --component xaline
    DEPENDS xaline
    COMMENT "Installing xaline..."
)

add_subdirectory(test)
