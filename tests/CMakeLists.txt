add_executable(aegis_core_smoke
    core_smoke.cpp
    file_type_test.cpp
)

target_link_libraries(aegis_core_smoke
    PRIVATE
        aegis_core
)

add_test(
    NAME aegis_core_smoke
    COMMAND aegis_core_smoke
)
