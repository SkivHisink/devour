# Opt-in, test-only extension. This file is absent from the 0.3.47 build graph.
if(NOT PROJECT_NAME STREQUAL "Devour")
    return()
endif()
cmake_language(DEFER CALL include "${PROJECT_SOURCE_DIR}/cmake/W2Phase1Targets.cmake")
