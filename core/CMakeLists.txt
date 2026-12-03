add_subdirectory(
    ${CMAKE_CURRENT_SOURCE_DIR}/../platform
    ${CMAKE_CURRENT_BINARY_DIR}/platform
)

add_subdirectory(
    ${CMAKE_CURRENT_SOURCE_DIR}/../scanner
    ${CMAKE_CURRENT_BINARY_DIR}/scanner
)

add_library(aegis_core STATIC
    src/core.cpp
)

target_include_directories(aegis_core
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_compile_features(aegis_core
    PUBLIC
        cxx_std_20
)

target_compile_definitions(aegis_core
    PRIVATE
        AEGIS_VERSION="${PROJECT_VERSION}"
)

target_link_libraries(aegis_core
    PUBLIC
        aegis_platform
        aegis_scanner
)

set_target_properties(aegis_core PROPERTIES
    POSITION_INDEPENDENT_CODE ON
)
