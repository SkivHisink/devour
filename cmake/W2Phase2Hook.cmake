# Opt-in offline-only phase2, never installed/linked by frozen W1 targets.
if(NOT PROJECT_NAME STREQUAL "Devour")
    return()
endif()
cmake_language(DEFER CALL include "${PROJECT_SOURCE_DIR}/cmake/W2Phase1Targets.cmake")
cmake_language(DEFER CALL include "${PROJECT_SOURCE_DIR}/cmake/W2Phase2Targets.cmake")
