add_library(aegis_client STATIC aegis_client.c)

target_include_directories(aegis_client PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}"
    "${CMAKE_CURRENT_SOURCE_DIR}/../common")

target_link_libraries(aegis_client PUBLIC advapi32)

# The SDK is dropped into a game that may be built with any CRT; keep the
# warnings tight but do not force a specific runtime on the consumer.
if(MSVC)
    target_compile_options(aegis_client PRIVATE /W4 /permissive-)
endif()
