add_executable(aegis_core_smoke
    core_smoke.cpp
)

target_link_libraries(aegis_core_smoke
    PRIVATE
        aegis_core
)

add_test(
    NAME aegis_core_smoke
    COMMAND aegis_core_smoke
)

add_executable(aegis_file_reader_test
    file_reader_test.cpp
)

target_link_libraries(aegis_file_reader_test
    PRIVATE
        aegis_scanner
)

add_test(
    NAME aegis_file_reader_test
    COMMAND aegis_file_reader_test
)

add_executable(aegis_scan_result_test
    scan_result_test.cpp
)

target_link_libraries(aegis_scan_result_test
    PRIVATE
        aegis_scanner
)

add_test(
    NAME aegis_scan_result_test
    COMMAND aegis_scan_result_test
)

add_executable(aegis_sha256_test
    sha256_test.cpp
)

target_link_libraries(aegis_sha256_test
    PRIVATE
        aegis_scanner
)

add_test(
    NAME aegis_sha256_test
    COMMAND aegis_sha256_test
)

add_executable(aegis_scanner_signature_test
    scanner_signature_test.cpp
)

target_link_libraries(aegis_scanner_signature_test
    PRIVATE
        aegis_scanner
)

add_test(
    NAME aegis_scanner_signature_test
    COMMAND aegis_scanner_signature_test
)

add_test(
    NAME aegis_cli_integration
    COMMAND ${CMAKE_COMMAND}
        "-DAEGIS_EXECUTABLE=$<TARGET_FILE:aegis>"
        "-DTEST_DIRECTORY=${CMAKE_CURRENT_BINARY_DIR}/cli-fixture"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/cli_test.cmake"
)

add_executable(aegis_static_analysis_test static_analysis_test.cpp)
target_link_libraries(aegis_static_analysis_test PRIVATE aegis_scanner)
add_test(NAME aegis_static_analysis_test COMMAND aegis_static_analysis_test)

add_executable(aegis_scanner_static_test scanner_static_test.cpp)
target_link_libraries(aegis_scanner_static_test PRIVATE aegis_scanner)
add_test(NAME aegis_scanner_static_test COMMAND aegis_scanner_static_test)
