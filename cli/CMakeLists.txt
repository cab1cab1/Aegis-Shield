add_executable(aegis
    main.cpp
)

target_compile_features(aegis
    PRIVATE
        cxx_std_20
)

target_link_libraries(aegis
    PRIVATE
        aegis_core
)
