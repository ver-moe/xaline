add_library(picohttpparser
    ${CMAKE_CURRENT_SOURCE_DIR}/picohttpparser/picohttpparser.c
)

target_include_directories(picohttpparser SYSTEM PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/picohttpparser
)

# target_compile_definitions(picohttpparser PRIVATE
#     __SSE4_2__
# )