add_executable(aegisctl
    main.c
    "${CMAKE_CURRENT_SOURCE_DIR}/../../service/driver_link.c")

target_include_directories(aegisctl PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/../../service"
    "${CMAKE_CURRENT_SOURCE_DIR}/../../common")

target_link_libraries(aegisctl PRIVATE advapi32)

if(MSVC)
    target_compile_options(aegisctl PRIVATE /W4 /permissive-)
endif()
