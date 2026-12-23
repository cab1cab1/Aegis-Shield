if(NOT DEFINED AEGIS_EXECUTABLE OR NOT DEFINED TEST_DIRECTORY)
    message(FATAL_ERROR "CLI test requires AEGIS_EXECUTABLE and TEST_DIRECTORY")
endif()

file(MAKE_DIRECTORY "${TEST_DIRECTORY}")
set(sample "${TEST_DIRECTORY}/sample.bin")
set(database "${TEST_DIRECTORY}/signatures.txt")

file(WRITE "${sample}" "Aegis CLI harmless fixture")
file(SHA256 "${sample}" sample_hash)
file(WRITE "${database}" "${sample_hash}\tAegis.Test.CLI\n")

execute_process(
    COMMAND "${AEGIS_EXECUTABLE}" scan
        --database "${database}"
        --json
        "${sample}"
    RESULT_VARIABLE threat_exit
    OUTPUT_VARIABLE threat_output
    ERROR_VARIABLE threat_error
)

if(NOT threat_exit EQUAL 1)
    message(FATAL_ERROR
        "Expected threat exit code 1, got '${threat_exit}'. "
        "stdout='${threat_output}' stderr='${threat_error}'")
endif()

if(NOT threat_output MATCHES "\"status\": \"Threat detected\"")
    message(FATAL_ERROR "Threat JSON report did not contain the expected status")
endif()

file(WRITE "${sample}" "A different harmless fixture")
execute_process(
    COMMAND "${AEGIS_EXECUTABLE}" scan
        --database "${database}"
        --json
        "${sample}"
    RESULT_VARIABLE clean_exit
    OUTPUT_VARIABLE clean_output
    ERROR_VARIABLE clean_error
)

if(NOT clean_exit EQUAL 0)
    message(FATAL_ERROR
        "Expected clean exit code 0, got '${clean_exit}'. "
        "stdout='${clean_output}' stderr='${clean_error}'")
endif()

if(NOT clean_output MATCHES "\"status\": \"Clean\"")
    message(FATAL_ERROR "Clean JSON report did not contain the expected status")
endif()

file(WRITE "${database}" "")
execute_process(
    COMMAND "${AEGIS_EXECUTABLE}" scan
        --database "${database}"
        --json
        "${sample}"
    RESULT_VARIABLE unknown_exit
    OUTPUT_VARIABLE unknown_output
    ERROR_VARIABLE unknown_error
)

if(NOT unknown_exit EQUAL 3)
    message(FATAL_ERROR
        "Expected unknown exit code 3 for an empty database, got '${unknown_exit}'. "
        "stdout='${unknown_output}' stderr='${unknown_error}'")
endif()

if(NOT unknown_output MATCHES "\"status\": \"Unknown\"")
    message(FATAL_ERROR "Unknown JSON report did not contain the expected status")
endif()
