add_executable(test_crypto test_crypto.cpp)
target_link_libraries(test_crypto PRIVATE xaline-core)
add_test(NAME test_crypto COMMAND test_crypto)

add_executable(test_markdown test_markdown.cpp)
target_link_libraries(test_markdown PRIVATE xaline-core)
add_test(NAME test_markdown COMMAND test_markdown)

add_executable(test_sqlite test_sqlite.cpp)
target_link_libraries(test_sqlite PRIVATE xaline-core)
add_test(NAME test_sqlite COMMAND test_sqlite)

add_executable(test_http_e2e test_http_e2e.cpp)
target_link_libraries(test_http_e2e PRIVATE xaline-core)
add_test(NAME test_http_e2e COMMAND test_http_e2e)

add_executable(test_waline_issues test_waline_issues.cpp)
target_link_libraries(test_waline_issues PRIVATE xaline-core)
add_test(NAME test_waline_issues COMMAND test_waline_issues)

add_executable(bench_server bench_server.cpp)
target_link_libraries(bench_server PRIVATE xaline-core)
if(WIN32)
    target_link_libraries(bench_server PRIVATE psapi)
endif()

if(XALINE_BUILD_FUZZER AND CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    add_executable(fuzz_parsers fuzz_parsers.cpp)
    target_link_libraries(fuzz_parsers PRIVATE xaline-core)
    target_compile_options(fuzz_parsers PRIVATE -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer)
    target_link_options(fuzz_parsers PRIVATE -fsanitize=fuzzer,address,undefined)
endif()
