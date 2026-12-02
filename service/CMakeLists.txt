add_executable(aegis-service
    main.c
    driver_link.c
    policy.c
    pipe.c)

target_include_directories(aegis-service PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}"
    "${CMAKE_CURRENT_SOURCE_DIR}/../common")

target_link_libraries(aegis-service PRIVATE advapi32 shell32)

if(MSVC)
    target_compile_options(aegis-service PRIVATE /W4 /permissive-)
    # A service does not need a console; the console mode is still reachable
    # through --console once attached to a terminal.
    set_target_properties(aegis-service PROPERTIES
        LINK_FLAGS "/SUBSYSTEM:CONSOLE /ENTRY:mainCRTStartup")
endif()
