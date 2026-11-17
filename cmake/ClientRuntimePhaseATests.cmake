# Build dependencies never execute a daemon, a platform factory or a lab fixture.
if(NOT WIN32 OR NOT DEVOUR_BUILD_TESTS OR NOT TARGET devour_client_runtime)
    return()
endif()
find_package(Python3 3.9 REQUIRED COMPONENTS Interpreter)
add_executable(devour_client_orchestrator_headless_tests
    tests/cli-a/ClientOrchestratorHeadlessTests.cpp)
target_link_libraries(devour_client_orchestrator_headless_tests PRIVATE
    "$<LINK_LIBRARY:WHOLE_ARCHIVE,devour_client_runtime>")
devour_enable_warnings(devour_client_orchestrator_headless_tests)
add_test(NAME cli-a2.headless-composition COMMAND devour_client_orchestrator_headless_tests)
add_test(NAME cli-a2.headless-link-graph
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/cli-a/check_runtime_boundary.py"
        --build "${CMAKE_CURRENT_BINARY_DIR}" --consumer devour_client_orchestrator_headless_tests.exe
        --require-whole-archive)
foreach(check IN ITEMS single-runtime-owner platform-guards)
    add_test(NAME cli-a2.${check}
        COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/cli-a/check_a2_contracts.py"
            --build "${CMAKE_CURRENT_BINARY_DIR}" --check ${check})
endforeach()
set(_devour_a2_tests cli-a2.headless-composition cli-a2.headless-link-graph
    cli-a2.single-runtime-owner cli-a2.platform-guards)
set(_devour_a2_targets devour_client_orchestrator_headless_tests devour_client_runtime_headless_tests)
if(DEVOUR_BUILD_GUI)
    add_executable(devour_client_orchestrator_gui_parity_tests
        tests/cli-a/ClientOrchestratorHeadlessTests.cpp)
    target_compile_definitions(devour_client_orchestrator_gui_parity_tests PRIVATE DEVOUR_A2_GUI_ADAPTER=1)
    target_link_libraries(devour_client_orchestrator_gui_parity_tests PRIVATE devour_application)
    devour_enable_warnings(devour_client_orchestrator_gui_parity_tests)
    add_test(NAME cli-a2.gui-inprocess-parity COMMAND devour_client_orchestrator_gui_parity_tests)
    add_test(NAME cli-a2.worker-proof-priority COMMAND devour_client_lifecycle_controller_tests
        --case-filter "first native proof")
    add_test(NAME cli-a2.recovery-authority COMMAND devour_client_lifecycle_controller_tests
        --case-filter "application Stop cancels replacement reconnect|application Stop queued during old teardown releases protection|Stop during native profile renewal prevents reconnect|native profile renewal resumes original Connect once|Stop cancels service Connect independently")
    list(APPEND _devour_a2_tests cli-a2.gui-inprocess-parity cli-a2.worker-proof-priority cli-a2.recovery-authority)
    list(APPEND _devour_a2_targets devour_client_orchestrator_gui_parity_tests
        devour_client_lifecycle_controller_tests devour_key_pool_controller_tests)
endif()
set_tests_properties(${_devour_a2_tests} PROPERTIES LABELS "cli-a2" TIMEOUT 120)
add_custom_target(devour_cli_a2_tests DEPENDS ${_devour_a2_targets})

# A3 only runs injected lease/composition models; the Windows provider is linked
# into runtime but never called by a host-PC test. Native session proof is A12.
foreach(kind IN ITEMS owner admission)
    if(kind STREQUAL "owner")
        set(_a3_source tests/unit/RuntimeOwnerLeaseTests.cpp)
    else()
        set(_a3_source tests/unit/RuntimeAdmissionTests.cpp)
    endif()
    add_executable(devour_runtime_${kind}_tests ${_a3_source})
    target_link_libraries(devour_runtime_${kind}_tests PRIVATE devour_client_runtime)
    devour_enable_warnings(devour_runtime_${kind}_tests)
endforeach()
add_test(NAME cli-a3.owner-before-composition COMMAND devour_runtime_admission_tests before)
add_test(NAME cli-a3.owner-aliases COMMAND devour_runtime_owner_tests aliases)
add_test(NAME cli-a3.owner-race COMMAND devour_runtime_owner_tests race)
add_test(NAME cli-a3.owner-revocation COMMAND devour_runtime_admission_tests revoke)

# Compile actual production source with BOTH fences removed. The same behavioral
# assertions must report each exact violation; no WILL_FAIL or separate model.
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/src/client_runtime/RuntimeAdmission.cpp")
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/src/client_runtime/RuntimeAdmission.cpp" _a3_original)
set(_a3_mutated "${_a3_original}")
foreach(fence IN ITEMS
    "    if (acquired.status!=RuntimeOwnerStatus::Acquired) return {acquired.status,{}};"
    "    if (!acquired.lease || !acquired.lease->held()) return {};"
    "    if (!state->held() || state->epoch!=epoch_) return false;")
    string(FIND "${_a3_mutated}" "${fence}" _a3_fence_at)
    if(_a3_fence_at LESS 0)
        message(FATAL_ERROR "A3 mutation anchor changed; review the behavioral negative control")
    endif()
    if(fence MATCHES "state->held")
        string(REPLACE "${fence}" "    if (!state->held()) return false;" _a3_mutated "${_a3_mutated}")
    else()
        string(REPLACE "${fence}" "" _a3_mutated "${_a3_mutated}")
    endif()
endforeach()
set(_a3_factory "    const bool admitted=ticket.run([&] { host->composition_=factory(ticket); });")
string(FIND "${_a3_mutated}" "${_a3_factory}" _a3_factory_at)
if(_a3_factory_at LESS 0)
    message(FATAL_ERROR "A3 factory mutation anchor changed")
endif()
string(REPLACE "${_a3_factory}"
    "    host->composition_=factory(ticket); const bool admitted=true;" _a3_mutated "${_a3_mutated}")
file(CONFIGURE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/generated/RuntimeAdmissionMutation.cpp"
    CONTENT "${_a3_mutated}" @ONLY)
add_executable(devour_runtime_owner_mutation_tests tests/unit/RuntimeAdmissionTests.cpp
    src/client_runtime/RuntimeOwnerLease.cpp "${CMAKE_CURRENT_BINARY_DIR}/generated/RuntimeAdmissionMutation.cpp")
target_include_directories(devour_runtime_owner_mutation_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
target_compile_features(devour_runtime_owner_mutation_tests PRIVATE cxx_std_20)
target_compile_definitions(devour_runtime_owner_mutation_tests PRIVATE DEVOUR_A3_MUTATION_CONTROL=1)
devour_enable_warnings(devour_runtime_owner_mutation_tests)
add_test(NAME cli-a3.owner-mutation-control COMMAND devour_runtime_owner_mutation_tests)
add_test(NAME cli-a3.registry COMMAND "${Python3_EXECUTABLE}"
    "${CMAKE_CURRENT_SOURCE_DIR}/tests/cli-a/check_a3_registry.py" --build "${CMAKE_CURRENT_BINARY_DIR}")
set_tests_properties(cli-a3.owner-before-composition cli-a3.owner-aliases cli-a3.owner-race
    cli-a3.owner-revocation cli-a3.owner-mutation-control cli-a3.registry
    PROPERTIES LABELS "cli-a3" TIMEOUT 30)
add_custom_target(devour_cli_a3_tests DEPENDS devour_runtime_owner_tests
    devour_runtime_admission_tests devour_runtime_owner_mutation_tests)

# A4 exercises only injected durable metadata I/O and inert native dependencies.
# The real GUI composition and Windows DPAPI provider are never invoked here.
add_executable(devour_runtime_desired_connection_store_tests tests/unit/DesiredConnectionStoreTests.cpp)
add_executable(devour_runtime_operation_ledger_tests tests/unit/OperationLedgerTests.cpp)
add_executable(devour_runtime_intent_recovery_tests tests/qt/RuntimeIntentRecoveryTests.cpp
    tests/unit/RuntimeIntentTunnelAgentTests.cpp)
foreach(target IN ITEMS devour_runtime_desired_connection_store_tests
    devour_runtime_operation_ledger_tests devour_runtime_intent_recovery_tests)
    target_link_libraries(${target} PRIVATE devour_client_runtime)
    devour_enable_warnings(${target})
endforeach()

# These are actual production translation units with both principal layers and
# the durable intent fence removed. Original behavior must pass first.
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/src/client_runtime/RuntimeStateTransaction.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/client_runtime/OperationAdmission.cpp")
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/src/client_runtime/RuntimeStateTransaction.cpp" _a4_tx)
set(_a4_owner_fence "    return ticket.run(mutation); // A4_OWNER_FENCE")
string(FIND "${_a4_tx}" "${_a4_owner_fence}" _a4_owner_at)
if(_a4_owner_at LESS 0)
    message(FATAL_ERROR "A4 transaction mutation anchor changed; review behavioral negative control")
endif()
string(REPLACE "${_a4_owner_fence}" "    (void)ticket; mutation(); return true; // A4_OWNER_FENCE" _a4_tx "${_a4_tx}")
file(CONFIGURE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/generated/RuntimeStateTransactionMutation.cpp"
    CONTENT "${_a4_tx}" @ONLY)
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/src/client_runtime/OperationAdmission.cpp" _a4_admission)
set(_a4_operation_owner_fence "    const bool allowed=ticket.run([&]{out=mutation();}); // A4_OPERATION_OWNER_FENCE")
string(FIND "${_a4_admission}" "${_a4_operation_owner_fence}" _a4_operation_owner_at)
if(_a4_operation_owner_at LESS 0)
    message(FATAL_ERROR "A4 operation owner mutation anchor changed; review behavioral negative control")
endif()
string(REPLACE "${_a4_operation_owner_fence}"
    "    (void)ticket; out=mutation(); const bool allowed=true; // A4_OPERATION_OWNER_FENCE"
    _a4_admission "${_a4_admission}")
set(_a4_intent_fence "// A4_INTENT_FENCE_BEGIN\n        if (!current) return RuntimeStateError::Revoked;\n        // A4_INTENT_FENCE_END")
string(FIND "${_a4_admission}" "${_a4_intent_fence}" _a4_intent_at)
if(_a4_intent_at LESS 0)
    message(FATAL_ERROR "A4 intent mutation anchor changed; review behavioral negative control")
endif()
string(REPLACE "${_a4_intent_fence}" "(void)current; // A4_INTENT_FENCE_REMOVED" _a4_admission "${_a4_admission}")
file(CONFIGURE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/generated/OperationAdmissionMutation.cpp"
    CONTENT "${_a4_admission}" @ONLY)
add_executable(devour_runtime_operation_mutation_tests tests/unit/OperationLedgerTests.cpp
    src/client_runtime/RuntimeOwnerLease.cpp src/client_runtime/RuntimeAdmission.cpp
    src/client_runtime/DesiredConnectionStore.cpp src/client_runtime/OperationLedger.cpp
    "${CMAKE_CURRENT_BINARY_DIR}/generated/RuntimeStateTransactionMutation.cpp"
    "${CMAKE_CURRENT_BINARY_DIR}/generated/OperationAdmissionMutation.cpp")
target_include_directories(devour_runtime_operation_mutation_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
target_link_libraries(devour_runtime_operation_mutation_tests PRIVATE devour_core nlohmann_json::nlohmann_json)
target_compile_features(devour_runtime_operation_mutation_tests PRIVATE cxx_std_20)
target_compile_definitions(devour_runtime_operation_mutation_tests PRIVATE DEVOUR_A4_MUTATION_CONTROL=1)
devour_enable_warnings(devour_runtime_operation_mutation_tests)

add_test(NAME cli-a4.desired-state COMMAND devour_runtime_desired_connection_store_tests desired)
add_test(NAME cli-a4.operation-ledger COMMAND devour_runtime_operation_ledger_tests ledger)
add_test(NAME cli-a4.transaction-crash-points COMMAND devour_runtime_desired_connection_store_tests crash)
add_test(NAME cli-a4.idempotency-cas COMMAND devour_runtime_operation_ledger_tests cas)
add_test(NAME cli-a4.stop-revokes-intent COMMAND devour_runtime_intent_recovery_tests stop)
add_test(NAME cli-a4.receipt-adoption COMMAND devour_runtime_intent_recovery_tests adoption)
add_test(NAME cli-a4.ownership-mutation-control COMMAND "${Python3_EXECUTABLE}"
    "${CMAKE_CURRENT_SOURCE_DIR}/tests/cli-a/check_a4_mutation.py"
    --normal "$<TARGET_FILE:devour_runtime_operation_ledger_tests>"
    --mutant "$<TARGET_FILE:devour_runtime_operation_mutation_tests>")
set_tests_properties(cli-a4.desired-state cli-a4.operation-ledger cli-a4.transaction-crash-points
    cli-a4.idempotency-cas cli-a4.stop-revokes-intent cli-a4.receipt-adoption
    cli-a4.ownership-mutation-control PROPERTIES LABELS "cli-a4" TIMEOUT 45)
add_custom_target(devour_cli_a4_tests DEPENDS devour_runtime_desired_connection_store_tests
    devour_runtime_operation_ledger_tests devour_runtime_intent_recovery_tests
    devour_runtime_operation_mutation_tests)

# A5 executes only pure codecs, injected peer facts and an inert real A4 runtime.
# Native Windows pipe/token/image methods are compiled, never called on this PC.
add_executable(devour_client_control_protocol_tests tests/unit/ClientControlProtocolTests.cpp)
add_executable(devour_runtime_peer_contract_tests tests/unit/RuntimePeerContractTests.cpp)
add_executable(devour_runtime_control_server_tests tests/qt/RuntimeControlServerTests.cpp)
foreach(target IN ITEMS devour_client_control_protocol_tests devour_runtime_peer_contract_tests
    devour_runtime_control_server_tests)
    target_link_libraries(${target} PRIVATE devour_client_control)
    devour_enable_warnings(${target})
endforeach()
foreach(selector IN ITEMS protocol snapshot-redaction command-catalog)
    add_test(NAME cli-a5.${selector} COMMAND devour_client_control_protocol_tests ${selector})
endforeach()
foreach(selector IN ITEMS pipe-auth-contract mutual-trust)
    add_test(NAME cli-a5.${selector} COMMAND devour_runtime_peer_contract_tests ${selector})
endforeach()
foreach(selector IN ITEMS operation-dispatch event-resnapshot slow-consumer)
    add_test(NAME cli-a5.${selector} COMMAND devour_runtime_control_server_tests ${selector})
endforeach()
set_tests_properties(cli-a5.protocol cli-a5.snapshot-redaction cli-a5.command-catalog
    cli-a5.pipe-auth-contract cli-a5.operation-dispatch cli-a5.event-resnapshot
    cli-a5.slow-consumer cli-a5.mutual-trust PROPERTIES LABELS "cli-a5" TIMEOUT 45)
add_custom_target(devour_cli_a5_tests DEPENDS devour_client_control_protocol_tests
    devour_runtime_peer_contract_tests devour_runtime_control_server_tests)

# A6 runs real owner/control/ledger composition with inert dependency injection.
# The native daemon, launch and logon task are built/inspected, never executed.
add_executable(devour_client_daemon_host_tests tests/qt/ClientDaemonHostTests.cpp)
add_executable(devour_runtime_supervisor_tests tests/unit/WindowsRuntimeSupervisorTests.cpp)
target_compile_definitions(devour_runtime_supervisor_tests PRIVATE
    DEVOUR_RUNTIME_SUPERVISOR_SOURCE_ROOT="${CMAKE_CURRENT_SOURCE_DIR}")
add_executable(devour_runtime_maintenance_tests tests/qt/RuntimeMaintenanceTests.cpp)
foreach(target IN ITEMS devour_client_daemon_host_tests devour_runtime_supervisor_tests devour_runtime_maintenance_tests)
    target_link_libraries(${target} PRIVATE devour_client_daemon_core)
    devour_enable_warnings(${target})
endforeach()
foreach(selector IN ITEMS daemon-host detach-lifetime crash-continuation)
    add_test(NAME cli-a6.${selector} COMMAND devour_client_daemon_host_tests ${selector})
endforeach()
foreach(selector IN ITEMS launcher-election supervisor-policy)
    add_test(NAME cli-a6.${selector} COMMAND devour_runtime_supervisor_tests ${selector})
endforeach()
foreach(selector IN ITEMS upgrade-drain stop-during-drain)
    add_test(NAME cli-a6.${selector} COMMAND devour_runtime_maintenance_tests ${selector})
endforeach()
add_test(NAME cli-a6.no-gui-launch COMMAND "${Python3_EXECUTABLE}"
    "${CMAKE_CURRENT_SOURCE_DIR}/tests/cli-a/check_daemon_headless.py" --build "${CMAKE_CURRENT_BINARY_DIR}")
set_tests_properties(cli-a6.daemon-host cli-a6.launcher-election cli-a6.supervisor-policy
    cli-a6.detach-lifetime cli-a6.crash-continuation cli-a6.upgrade-drain
    cli-a6.stop-during-drain cli-a6.no-gui-launch PROPERTIES LABELS "cli-a6" TIMEOUT 45)
add_custom_target(devour_cli_a6_tests DEPENDS devour-clientd devour_client_daemon_host_tests
    devour_runtime_supervisor_tests devour_runtime_maintenance_tests)
if(TARGET devour_key_pool_controller_tests)
    add_dependencies(devour_cli_a6_tests devour_key_pool_controller_tests)
endif()

# A7 property/model parity uses QCoreApplication only. ApplicationController's
# actual metaobject is a test oracle; no GUI application or platform factory runs.
add_executable(devour_runtime_storage_ownership_tests tests/unit/RuntimeStorageOwnershipTests.cpp
    tests/unit/RuntimeStorageStopTests.cpp tests/unit/RuntimeStorageAuxiliaryTests.cpp)
target_link_libraries(devour_runtime_storage_ownership_tests PRIVATE devour_client_control Qt6::Core)
devour_enable_warnings(devour_runtime_storage_ownership_tests)
add_executable(devour_remote_runtime_adapter_tests tests/qt/RemoteRuntimeAdapterTests.cpp
    app/ApplicationController.cpp app/ApplicationController.h)
target_link_libraries(devour_remote_runtime_adapter_tests PRIVATE devour_remote_runtime_adapter)
target_compile_definitions(devour_remote_runtime_adapter_tests PRIVATE
    DEVOUR_REMOTE_SOURCE_ROOT="${CMAKE_CURRENT_SOURCE_DIR}")
if(WIN32)
    target_link_libraries(devour_remote_runtime_adapter_tests PRIVATE shell32)
endif()
devour_enable_warnings(devour_remote_runtime_adapter_tests)
add_executable(devour_runtime_dpapi_restart_fixture tests/helpers/RuntimeDpapiRestartFixture.cpp)
target_link_libraries(devour_runtime_dpapi_restart_fixture PRIVATE devour_client_runtime Qt6::Core)
devour_enable_warnings(devour_runtime_dpapi_restart_fixture)
foreach(selector IN ITEMS storage-single-writer dpapi-identity-contract)
    add_test(NAME cli-a7.${selector} COMMAND devour_runtime_storage_ownership_tests ${selector})
endforeach()
foreach(selector IN ITEMS gui-property-parity gui-remote-actions language-revision frontend-no-store-writes)
    add_test(NAME cli-a7.${selector} COMMAND devour_remote_runtime_adapter_tests ${selector})
endforeach()
add_test(NAME cli-a7.dpapi-restart-roundtrip COMMAND devour_runtime_dpapi_restart_fixture --lab-roundtrip)
set_tests_properties(cli-a7.storage-single-writer cli-a7.dpapi-identity-contract cli-a7.dpapi-restart-roundtrip
    cli-a7.gui-property-parity cli-a7.gui-remote-actions cli-a7.language-revision
    cli-a7.frontend-no-store-writes PROPERTIES LABELS "cli-a7" TIMEOUT 45)
set_tests_properties(cli-a7.dpapi-restart-roundtrip PROPERTIES DISABLED TRUE)
add_custom_target(devour_cli_a7_tests DEPENDS devour_runtime_storage_ownership_tests
    devour_remote_runtime_adapter_tests devour_runtime_dpapi_restart_fixture)

# A8a source/inert contracts. Native identity and installed upgrade acceptance
# remain DISABLED lab gates; no native helper or installer executes here.
add_executable(devour_windows_client_runtime_trust_tests tests/unit/WindowsClientRuntimeTrustTests.cpp)
target_link_libraries(devour_windows_client_runtime_trust_tests PRIVATE devour_core devour_client_control)
target_compile_features(devour_windows_client_runtime_trust_tests PRIVATE cxx_std_20)
devour_enable_warnings(devour_windows_client_runtime_trust_tests)
add_executable(devour_runtime_trust_stop_tests tests/unit/RuntimeTrustStopTests.cpp)
target_link_libraries(devour_runtime_trust_stop_tests PRIVATE devour_client_daemon_core)
devour_enable_warnings(devour_runtime_trust_stop_tests)
foreach(selector IN ITEMS agent-caller-roles trust-atomic-update frontend-cannot-call-agent)
    add_test(NAME cli-a8.${selector} COMMAND devour_windows_client_runtime_trust_tests ${selector})
endforeach()
add_test(NAME cli-a8.owner-stop-authority COMMAND devour_runtime_trust_stop_tests owner-stop-authority)
foreach(selector IN ITEMS trust-upgrade-restore trust-rollback old-new-client-binding)
    add_test(NAME cli-a8.${selector} COMMAND powershell.exe -NoProfile -File
        "${CMAKE_CURRENT_SOURCE_DIR}/scripts/cli-a/test-runtime-trust-lab.ps1" -Selector cli-a8.${selector})
    set_tests_properties(cli-a8.${selector} PROPERTIES DISABLED TRUE)
endforeach()
set_tests_properties(cli-a8.agent-caller-roles cli-a8.trust-atomic-update cli-a8.frontend-cannot-call-agent
    cli-a8.trust-upgrade-restore cli-a8.trust-rollback cli-a8.old-new-client-binding cli-a8.owner-stop-authority
    PROPERTIES LABELS "cli-a8" TIMEOUT 45)
add_custom_target(devour_cli_a8_tests DEPENDS devour_windows_client_runtime_trust_tests devour_runtime_trust_stop_tests)
