cmake_minimum_required(VERSION 3.20)

project(AegisShield
    VERSION 0.1.0
    DESCRIPTION "Cross-platform defensive security suite"
    LANGUAGES CXX
)

include(CTest)

add_subdirectory(platform)
add_subdirectory(scanner)
add_subdirectory(core)
add_subdirectory(cli)

if(BUILD_TESTING)
    add_subdirectory(tests)
endif()
