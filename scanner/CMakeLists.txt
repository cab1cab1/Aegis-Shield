add_library(aegis_scanner STATIC
    src/file_type.cpp
    src/file_reader.cpp
    src/scan_result.cpp
    src/sha256.cpp
    src/signature_db.cpp
    src/scanner.cpp
)

target_include_directories(aegis_scanner
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_compile_features(aegis_scanner
    PUBLIC
        cxx_std_20
)

set_target_properties(aegis_scanner PROPERTIES
    POSITION_INDEPENDENT_CODE ON
)
