if(NOT DEVOUR_BUILD_TESTS)
    message(FATAL_ERROR "W2 phase 1 only exists as offline test targets")
endif()
add_library(devour_w2_phase1 STATIC
    src/client/RulesetContract.cpp src/client/RulesetTrust.cpp src/client/RulesetIdna.cpp
    src/client/RulesetAuthorityRegistry.cpp src/client/RulesetCache.cpp
    src/agent/RulesetSplitExtension.cpp)
target_include_directories(devour_w2_phase1 PUBLIC "${PROJECT_SOURCE_DIR}/src")
target_link_libraries(devour_w2_phase1 PUBLIC nlohmann_json::nlohmann_json OpenSSL::Crypto)
target_compile_features(devour_w2_phase1 PUBLIC cxx_std_20)
foreach(w2_case IN ITEMS Contract Trust Cache)
    string(TOLOWER "${w2_case}" w2_name)
    add_executable(devour_w2_ruleset_${w2_name}_tests "tests/unit/Ruleset${w2_case}Tests.cpp")
    target_link_libraries(devour_w2_ruleset_${w2_name}_tests PRIVATE devour_w2_phase1)
    target_compile_definitions(devour_w2_ruleset_${w2_name}_tests PRIVATE
        DEVOUR_W2_FIXTURE_DIR="${PROJECT_SOURCE_DIR}/tests/fixtures/w2/rulesets")
    add_test(NAME w2-ruleset-${w2_name} COMMAND devour_w2_ruleset_${w2_name}_tests)
endforeach()
add_executable(devour_w2_split_extension_tests tests/unit/RulesetSplitExtensionTests.cpp)
target_link_libraries(devour_w2_split_extension_tests PRIVATE devour_w2_phase1 devour_core)
target_compile_definitions(devour_w2_split_extension_tests PRIVATE
    DEVOUR_W2_FIXTURE_DIR="${PROJECT_SOURCE_DIR}/tests/fixtures/w2/rulesets")
add_test(NAME w2-split-extension COMMAND devour_w2_split_extension_tests)
# No production links, install rules, native DLLs or new enforcement paths.
