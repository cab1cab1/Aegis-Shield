if(WIN32)
    set(AEGIS_PLATFORM_SOURCE
        src/platform_windows.cpp
    )

elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    set(AEGIS_PLATFORM_SOURCE
        src/platform_linux.cpp
    )

else()
    message(FATAL_ERROR
        "Aegis-Shield does not support this platform yet."
    )
endif()

add_library(aegis_platform STATIC
    ${AEGIS_PLATFORM_SOURCE}
)

target_include_directories(aegis_platform
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_compile_features(aegis_platform
    PUBLIC
        cxx_std_20
)

if(WIN32)
    target_link_libraries(aegis_platform
        PRIVATE
            advapi32
    )
endif()

set_target_properties(aegis_platform PROPERTIES
    POSITION_INDEPENDENT_CODE ON
)
