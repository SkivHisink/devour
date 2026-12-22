# The GUI constructs this same runtime in process. Presentation and QR/image
# decoding stay in devour_application; no daemon composition is admitted here.
add_library(devour_client_runtime STATIC
    src/client_runtime/RuntimeStorageOwnership.cpp src/client_runtime/RuntimeStorageOwnership.h
    src/client_runtime/RuntimeOwnedStores.cpp src/client_runtime/RuntimeOwnedStores.h
    src/client_runtime/RuntimePresentationView.cpp src/client_runtime/RuntimePresentationView.h
    src/client_runtime/RuntimeOwnerLease.cpp src/client_runtime/RuntimeOwnerLease.h
    src/client_runtime/RuntimeAdmission.cpp src/client_runtime/RuntimeAdmission.h
    src/client_runtime/DesiredConnectionStore.cpp src/client_runtime/DesiredConnectionStore.h
    src/client_runtime/OperationLedger.cpp src/client_runtime/OperationLedger.h
    src/client_runtime/RuntimeStateTransaction.cpp src/client_runtime/RuntimeStateTransaction.h
    src/client_runtime/OperationAdmission.cpp src/client_runtime/OperationAdmission.h
    src/client_runtime/ClientOrchestratorRuntimeIntent.cpp
    src/client_runtime/RuntimeIntentTunnelAgent.cpp src/client_runtime/RuntimeIntentTunnelAgent.h
    src/client_runtime/ClientOrchestrator.cpp src/client_runtime/ClientOrchestrator.h
    src/client_runtime/ClientKeyPool.h
    src/client_runtime/RuntimeKeyPool.cpp src/client_runtime/RuntimeKeyPool.h
    src/client_runtime/RuntimeCommandTypes.cpp src/client_runtime/RuntimeCommandTypes.h
    src/client_runtime/RuntimeLanguagePreferences.cpp src/client_runtime/RuntimeLanguagePreferences.h
    src/client_runtime/RuntimeLogReader.cpp src/client_runtime/RuntimeLogReader.h
    app/ClientAccounts.cpp app/ClientAccounts.h
    app/ClientLifecycleController.cpp app/ClientLifecycleController.h
    app/ClientLifecycleComposition.h
    app/ConfiguredClientLifecycleRuntime.cpp app/ConfiguredClientLifecycleRuntime.h
    app/ClientLifecyclePolicy.cpp
    app/SignedClientMetadataRuntime.cpp app/SignedClientMetadataRuntime.h
    app/ClientDevicesContract.cpp app/ClientDevicesContract.h
    app/SignedClientDevicesRuntime.cpp app/SignedClientDevicesRuntime.h
    app/SignedSubscriptionRuntime.cpp app/SignedSubscriptionRuntime.h
    app/CachedSubscriptionOnlyRuntime.cpp app/CachedSubscriptionOnlyRuntime.h
    app/DiagnosticsUiSnapshot.h
    app/DiagnosticsAgentBridge.cpp app/DiagnosticsAgentBridge.h
    app/DiagnosticsSubmissionRuntime.cpp app/DiagnosticsSubmissionRuntime.h
    app/DiagnosticsPendingStore.cpp app/DiagnosticsPendingStore.h
    app/ClientDevicesController.cpp app/ClientDevicesController.h
    app/LocalNetworkController.cpp app/LocalNetworkController.h
    app/OwnLocalNetworkController.cpp app/OwnLocalNetworkController.h
    src/client/OwnLocalNetwork.cpp src/client/OwnLocalNetwork.h
    app/ClientMetadataController.cpp app/ClientMetadataController.h
    app/ClientSubscriptionController.cpp app/ClientSubscriptionController.h
    app/SubscriptionNotificationLedger.cpp app/SubscriptionNotificationLedger.h
    app/DiagnosticsController.cpp app/DiagnosticsController.h
    app/ProtectionController.cpp app/ProtectionController.h
    app/ClientUpdateController.cpp app/ClientUpdateController.h
    app/ClientUpdateDiscoveryController.cpp app/ClientUpdateDiscoveryController.h
    app/GitHubReleaseAsset.cpp app/GitHubReleaseAsset.h
    app/QtUpdateFeedTransport.cpp app/QtUpdateFeedTransport.h
    app/WindowsUsersController.cpp app/WindowsUsersController.h
    app/ClientSignedUpdateRuntime.cpp app/ClientSignedUpdateRuntime.h)

if(WIN32)
    target_sources(devour_client_runtime PRIVATE app/ClientLifecycleComposition.cpp
        src/client_runtime/windows/WindowsRuntimeOwnerLease.cpp
        src/client_runtime/windows/WindowsRuntimeOwnerLease.h
        src/client_runtime/windows/WindowsDpapiRuntimeStateStore.cpp
        src/client_runtime/windows/WindowsDpapiRuntimeStateStore.h)
    target_link_libraries(devour_client_runtime PRIVATE advapi32 user32)
elseif(ANDROID)
    target_sources(devour_client_runtime PRIVATE app/ClientLifecycleCompositionAndroid.cpp
        app/AndroidRoutingRules.cpp app/AndroidRoutingRules.h)
    target_link_libraries(devour_client_runtime PRIVATE
        devour_android_secure_storage devour_android_platform_runtime
        devour_android_vpn_service_bridge)
elseif(APPLE)
    target_sources(devour_client_runtime PRIVATE app/ClientLifecycleCompositionApple.cpp)
elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    target_sources(devour_client_runtime PRIVATE app/ClientLifecycleCompositionLinux.cpp
        src/client_runtime/PlatformCompositionLinux.cpp src/client_runtime/PlatformCompositionLinux.h)
    target_link_libraries(devour_client_runtime PRIVATE
        devour_linux_secure_storage devour_linux_system_bus_transport)
else()
    target_sources(devour_client_runtime PRIVATE app/ClientLifecycleCompositionUnavailable.cpp)
endif()

# Runtime-only command services reuse current controllers. Keep split editor
# objects outside the GUI-linked owner archive: shipped GUI owns those objects.
add_library(devour_runtime_workflows STATIC
    src/client_runtime/RuntimeAccountCommands.cpp src/client_runtime/RuntimeAccountCommands.h
    src/client_runtime/RuntimePolicyCommands.cpp src/client_runtime/RuntimePolicyCommands.h
    src/client_runtime/RuntimePresentationCommands.cpp src/client_runtime/RuntimePresentationCommands.h
    app/SplitTunnelController.cpp app/SplitTunnelController.h
    app/ApplicationSplitDraft.cpp app/ApplicationSplitDraft.h
    app/InverseSplitDraft.cpp app/InverseSplitDraft.h)
target_link_libraries(devour_runtime_workflows PUBLIC devour_client_runtime Qt6::Core Qt6::Network)
target_compile_features(devour_runtime_workflows PUBLIC cxx_std_20)
if(WIN32)
    target_link_libraries(devour_runtime_workflows PRIVATE psapi)
endif()
devour_enable_warnings(devour_runtime_workflows)

# A5 is an opt-in control adapter; the existing GUI keeps its in-process runtime.
# Linking it creates no listener, process, platform composition or native I/O.
add_library(devour_client_control STATIC
    src/client_runtime/RuntimeCommands.cpp src/client_runtime/RuntimeCommands.h
    src/control/RuntimePresentationSnapshot.cpp src/control/RuntimePresentationSnapshot.h
    src/control/RuntimePresentationTranslations.cpp src/control/RuntimePresentationTranslations.h
    src/control/ControlProtocol.cpp src/control/ControlProtocol.h
    src/control/ClientSnapshot.cpp src/control/ClientSnapshot.h
    src/control/CommandCatalog.cpp src/control/CommandCatalog.h
    src/control/ClientControlServer.cpp src/control/ClientControlServer.h
    src/control/ClientControlClient.cpp src/control/ClientControlClient.h
    src/control/RuntimeSnapshotBuilder.cpp src/control/RuntimeSnapshotBuilder.h
    src/control/RuntimeIdentity.cpp src/control/RuntimeIdentity.h
    src/control/windows/WindowsRuntimePipe.cpp src/control/windows/WindowsRuntimePipe.h
    src/control/windows/WindowsRuntimePeerVerifier.cpp src/control/windows/WindowsRuntimePeerVerifier.h
    src/control/windows/WindowsFrontendReceipt.cpp src/control/windows/WindowsFrontendReceipt.h)
target_link_libraries(devour_client_control PUBLIC devour_client_runtime devour_runtime_workflows Qt6::Core)
target_compile_features(devour_client_control PUBLIC cxx_std_20)
if(WIN32)
    target_link_libraries(devour_client_control PRIVATE advapi32 bcrypt version)
endif()
devour_enable_warnings(devour_client_control)

# A7 opt-in QtCore frontend. Linking creates no runtime, writer, or listener;
# the shipped GUI retains its existing in-process composition until A13.
add_library(devour_remote_runtime_adapter STATIC
    app/RemoteRuntimeAdapter.cpp app/RemoteRuntimeAdapter.h
    app/RemoteRuntimeModels.cpp app/RemoteRuntimeModels.h)
target_link_libraries(devour_remote_runtime_adapter PUBLIC devour_client_control Qt6::Core)
target_compile_features(devour_remote_runtime_adapter PUBLIC cxx_std_20)
devour_enable_warnings(devour_remote_runtime_adapter)

# A6 off-package daemon. No install/startup/GUI composition rules are added.
if(WIN32)
    add_library(devour_client_daemon_core STATIC
        runtime/ClientDaemonHost.cpp runtime/ClientDaemonHost.h
        runtime/windows/WindowsRuntimeLauncher.cpp runtime/windows/WindowsRuntimeLauncher.h
        runtime/windows/WindowsRuntimeSupervisor.cpp runtime/windows/WindowsRuntimeSupervisor.h
        runtime/windows/WindowsRuntimeMaintenance.cpp runtime/windows/WindowsRuntimeMaintenance.h)
    target_link_libraries(devour_client_daemon_core PUBLIC devour_client_control Qt6::Core
        PRIVATE advapi32 bcrypt version)
    target_compile_features(devour_client_daemon_core PUBLIC cxx_std_20)
    devour_enable_warnings(devour_client_daemon_core)
    enable_language(RC)
    configure_file(runtime/devour-clientd.rc.in "${CMAKE_CURRENT_BINARY_DIR}/generated/runtime/devour-clientd.rc" @ONLY)
    add_executable(devour-clientd runtime/main.cpp "${CMAKE_CURRENT_BINARY_DIR}/generated/runtime/devour-clientd.rc")
    target_link_libraries(devour-clientd PRIVATE devour_client_daemon_core)
    set_target_properties(devour-clientd PROPERTIES WIN32_EXECUTABLE FALSE)
    devour_enable_warnings(devour-clientd)
elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT ANDROID)
    # A16 builds the shared inert host, but the Linux executable refuses before
    # native ownership/composition. UID/socket/grants/agent dispatch are A17.
    # WindowsRuntimeMaintenance is pure drain policy: no Windows API or I/O.
    add_library(devour_client_daemon_core STATIC
        runtime/ClientDaemonHost.cpp runtime/ClientDaemonHost.h
        runtime/windows/WindowsRuntimeMaintenance.cpp runtime/windows/WindowsRuntimeMaintenance.h)
    target_link_libraries(devour_client_daemon_core PUBLIC devour_client_control Qt6::Core)
    target_compile_features(devour_client_daemon_core PUBLIC cxx_std_20)
    devour_enable_warnings(devour_client_daemon_core)
    add_executable(devour-clientd runtime/linux/main.cpp)
    target_link_libraries(devour-clientd PRIVATE devour_client_daemon_core)
    target_link_options(devour-clientd PRIVATE "-Wl,-Map,$<TARGET_FILE:devour-clientd>.map")
    devour_enable_warnings(devour-clientd)
endif()

target_include_directories(devour_client_runtime
    PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}"
    PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/generated")
target_link_libraries(devour_client_runtime
    PUBLIC devour_core Qt6::Core Qt6::Network
    PRIVATE devour_qt_client nlohmann_json::nlohmann_json)
target_compile_features(devour_client_runtime PUBLIC cxx_std_20)
target_compile_definitions(devour_client_runtime PUBLIC
    DEVOUR_ENABLE_DEMO_MODE=$<BOOL:${DEVOUR_ENABLE_DEMO_MODE}>)
if(DEVOUR_ENABLE_DEMO_MODE)
    target_link_libraries(devour_client_runtime PUBLIC devour_fake_agent)
endif()
devour_enable_warnings(devour_client_runtime)

# Whole-archive resolves all production composition members without invoking
# those factories. This works in both the desktop and runtime-only graph.
if(WIN32 AND DEVOUR_BUILD_TESTS)
    find_package(Python3 3.9 REQUIRED COMPONENTS Interpreter)
    add_executable(devour_client_runtime_headless_tests
        tests/cli-a/ClientRuntimeHeadlessTests.cpp)
    # Resolve every production composition member, including factories that
    # this inert test must never call. Ordinary archive extraction would only
    # prove the lifecycle worker subset is independently linkable.
    target_link_libraries(devour_client_runtime_headless_tests PRIVATE
        "$<LINK_LIBRARY:WHOLE_ARCHIVE,devour_client_runtime>")
    devour_enable_warnings(devour_client_runtime_headless_tests)
    add_test(NAME cli-a1.headless-lifecycle COMMAND devour_client_runtime_headless_tests)
    add_test(NAME cli-a1.headless-link-graph
        COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/cli-a/check_runtime_boundary.py"
            --build "${CMAKE_CURRENT_BINARY_DIR}" --require-whole-archive)
    set_tests_properties(cli-a1.headless-lifecycle cli-a1.headless-link-graph
        PROPERTIES LABELS "cli-a1" TIMEOUT 20)
    if(DEVOUR_BUILD_GUI)
        add_test(NAME cli-a1.gui-link-negative-control
            COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/cli-a/check_runtime_boundary.py"
                --build "${CMAKE_CURRENT_BINARY_DIR}"
                --consumer devour_key_pool_controller_tests.exe --expect-gui-rejection)
        set_tests_properties(cli-a1.gui-link-negative-control PROPERTIES LABELS "cli-a1" TIMEOUT 20)
        add_custom_target(devour_cli_a1_tests DEPENDS devour_client_runtime_headless_tests
            devour_key_pool_controller_tests)
    else()
        add_custom_target(devour_cli_a1_tests DEPENDS devour_client_runtime_headless_tests)
    endif()
endif()

if(NOT DEVOUR_BUILD_GUI)
    foreach(component IN ITEMS Gui Qml Quick QuickControls2 QuickShapes Widgets)
        if(TARGET Qt6::${component})
            message(FATAL_ERROR "Runtime-only configuration discovered Qt6::${component}")
        endif()
    endforeach()
    set(_devour_runtime_components)
    foreach(component IN LISTS DEVOUR_QT_COMPONENTS)
        list(APPEND _devour_runtime_components "\"${component}\"")
    endforeach()
    list(JOIN _devour_runtime_components ", " _devour_runtime_components_json)
    file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/client-runtime-discovery.json"
        "{\n  \"noGuiTargets\": true,\n  \"configuredComponents\": [${_devour_runtime_components_json}],\n  \"qtVersion\": \"${Qt6_VERSION}\"\n}\n")
endif()
