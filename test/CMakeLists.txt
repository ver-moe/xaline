add_executable(test-Socket SocketTest.cpp)
target_link_libraries(test-Socket PRIVATE xaline-common ws2_32)

add_executable(test-CDNtest CDNtest.cpp)
target_link_libraries(test-CDNtest PRIVATE xaline-common ws2_32)

add_executable(test-DNSQuery DNSQueryTest.cpp)
target_link_libraries(test-DNSQuery PRIVATE xaline-common)

add_executable(test-File FileTest.cpp)
target_link_libraries(test-File PRIVATE xaline-common)

add_executable(test-HttpServerTest HttpServerTest.cpp)
target_link_libraries(test-HttpServerTest PRIVATE xaline-common picohttpparser ws2_32)

add_executable(test-ExpectedTest ExpectedTest.cpp)
target_link_libraries(test-ExpectedTest PRIVATE xaline-common)

add_executable(test-BenchPool BenchPool.cpp)
target_link_libraries(test-BenchPool PRIVATE xaline-common)

add_executable(test-BenchPoolv2 BenchPoolv2.cpp)
target_link_libraries(test-BenchPoolv2 PRIVATE xaline-common)

add_executable(test-HALOtest HALOtest.cpp)
target_link_libraries(test-HALOtest PRIVATE xaline-common  ws2_32)