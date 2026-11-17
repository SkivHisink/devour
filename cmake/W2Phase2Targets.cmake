if(NOT DEVOUR_BUILD_TESTS)
    message(FATAL_ERROR "W2 Xray phase2 is offline test-only")
endif()
add_library(devour_w2_xray_split STATIC src/agent/TunnelDnsAssociationBroker.cpp
    src/agent/XraySplitFlowController.cpp src/agent/XraySplitClientConfig.cpp)
target_link_libraries(devour_w2_xray_split PUBLIC devour_w2_phase1 devour_core Qt6::Network)
target_compile_features(devour_w2_xray_split PUBLIC cxx_std_20)
add_executable(devour_w2_xray_split_tests tests/unit/XraySplitFlowTests.cpp)
target_link_libraries(devour_w2_xray_split_tests PRIVATE devour_w2_xray_split)
target_compile_definitions(devour_w2_xray_split_tests PRIVATE
    DEVOUR_W2_FIXTURE_DIR="${PROJECT_SOURCE_DIR}/tests/fixtures/w2/rulesets")
add_test(NAME w2-xray-split COMMAND devour_w2_xray_split_tests)
