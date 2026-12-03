project(AegisShield
    VERSION 0.1.0
    DESCRIPTION "Cross-platform defensive security suite"
    LANGUAGES C CXX
)

if(BUILD_TESTING)
    add_subdirectory(tests)
endif()