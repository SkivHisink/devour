cmake_minimum_required(VERSION 3.25)

if(NOT DEFINED DEVOUR_SOURCE_DIR OR NOT IS_DIRECTORY "${DEVOUR_SOURCE_DIR}")
    message(FATAL_ERROR "DEVOUR_SOURCE_DIR must name the repository root")
endif()

function(read_required relative_path output)
    set(path "${DEVOUR_SOURCE_DIR}/${relative_path}")
    if(NOT EXISTS "${path}" OR IS_DIRECTORY "${path}")
        message(FATAL_ERROR "Missing OpenVPN runtime contract file ${relative_path}")
    endif()
    file(READ "${path}" contents)
    set(${output} "${contents}" PARENT_SCOPE)
endfunction()

function(require_contains source label)
    foreach(required IN LISTS ARGN)
        string(FIND "${source}" "${required}" position)
        if(position EQUAL -1)
            message(FATAL_ERROR "${label} lost fail-closed contract '${required}'")
        endif()
    endforeach()
endfunction()

read_required("src/agent/windows/WindowsOpenVpnRuntime.h" runtime_header)
read_required("src/agent/windows/WindowsOpenVpnRuntime.cpp" runtime_source)
read_required("src/agent/windows/WindowsUserspaceRuntimeSupport.cpp" process_support)
read_required("src/agent/windows/WindowsOpenVpnLogReadiness.h" readiness_header)
read_required("src/agent/windows/WindowsOpenVpnLogReadiness.cpp" readiness_source)
read_required("tests/unit/WindowsOpenVpnLogReadinessTests.cpp" readiness_tests)
read_required("tests/unit/WindowsOpenVpnRuntimeTests.cpp" runtime_tests)
read_required("src/agent/OpenVpnClientConfig.cpp" renderer_source)
read_required("agent/windows/AgentServiceMain.cpp" service_source)
read_required("scripts/provision-agent.ps1" provision_source)
read_required("scripts/verify-windows-desktop.ps1" verifier_source)
read_required("scripts/fetch-windows-openvpn-engine.ps1" fetch_source)
read_required("cmake/ProtocolEnginePins.cmake" pins_source)
read_required("CMakeLists.txt" cmake_source)

set(runtime_contract "${runtime_header}${runtime_source}${process_support}")
require_contains("${runtime_contract}" "Windows OpenVPN runtime"
    WindowsOpenVpnBootstrapLuid
    windowsOpenVpnAdapterGuid
    openvpn.exe
    libcrypto-3-x64.dll
    libssl-3-x64.dll
    libpkcs11-helper-1.dll
    vcruntime140.dll
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    JOB_OBJECT_LIMIT_ACTIVE_PROCESS
    JOB_OBJECT_UILIMIT_HANDLES
    "createRestrictedWindowsEngineProcess(WindowsEnginePrivileges::ExistingAdapter"
    holdWindowsVerifiedImage
    CREATE_SUSPENDED
    "--config stdin --service"
    WindowsOpenVpnLanInterfaceAlias
    WindowsOpenVpnDriver::TapWindows6
    WindowsOpenVpnLogReadiness
    tapDhcpGateway
    interfaceIpv4Mtu
    IP_ADAPTER_DHCP_ENABLED
    IpDadStatePreferred
    Dhcpv4Server
    "bool matches = negotiated && gateway && mtu &&"
    "addresses == std::vector<WireGuardIpPrefix>{negotiated->address}"
    "*gateway == negotiated->gateway"
    "matches = matches && record->readiness->ready() &&"
    "record->readiness->tapNegotiation() == negotiated"
    "if (!matches)"
    "configuration.interfaceAlias != (configuration.lanOnly ? WindowsOpenVpnLanInterfaceAlias : L\"DevourOpenVPN\")"
    prepareLanAdoptingAddresses
    commitLan
    ConvertInterfaceLuidToGuid
    excludedAdapterGuids
    prepareAdoptingAddresses
    releaseMissingInterface
    isValidWindowsOpenVpnRuntimeConfiguration)

require_contains("${runtime_contract}" "OpenVPN bounded failure diagnostics"
    WindowsOpenVpnStartFailure
    WindowsOpenVpnFailureLog
    lastStartFailure
    "const auto nativeError = creation.systemError"
    "WindowsOpenVpnStartStage::CreateProcess, nativeError"
    "const auto primaryError = processApi_->lastStartError()"
    "failure.category = record->failureLog.category()"
    "failure.exitCode = exitCode"
    "recordOpenVpnFailure(failure)"
    "record->failureLog.finish()"
    "diagnostics::Field::SystemError"
    "diagnostics::Field::AdapterError"
    "AUTH: Received control message: AUTH_FAILED"
    "TLS Error:"
    "0x10U | 0x2000U"
    "std::ranges::fill(line_, '\\0')")

require_contains("${runtime_tests}" "OpenVPN negative failure regressions"
    nativeCreateProcessErrorSurvivesCleanup
    brokenConfigurationPipeKeepsWorkerNativeError
    "creation.systemError != ERROR_SUCCESS"
    "creation.systemError != NativeErrorSentinel"
    "failure.systemError == capturedNativeError"
    "SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX"
    "--launch-refusal-stub"
    "devour_windows_openvpn_launch_stub.exe"
    "error == baselineError"
    machineReadableFailuresAreBoundedAndDoNotClassifyPeerText
    startCauseIsCapturedBeforeSuccessfulOrFailedCleanup
    clearFailureOnStop
    "TLS Error: TLS handshake failed"
    "AUTH_FAILED_FAKE"
    "std::string(2048U, 'x')"
    "health.error == VpnAdapterError::EngineExited")

require_contains("${readiness_header}${readiness_source}" "Owned DCO/TAP readiness"
    WindowsOpenVpnLogReadiness
    DcoOpenedPrefix
    "Notified TAP-Windows driver to set a DHCP IP/netmask of "
    "Initialization Sequence Completed"
    "consumePrefix(body, alias)"
    "frame->flags == 1U"
    "driver_ == WindowsOpenVpnDriver::Dco"
    "driver_ == WindowsOpenVpnDriver::TapWindows6"
    "matchesGuid(body.substr(0U, 38U), guid)"
    "result.address.prefixLength = 30U"
    "/255.255.255.252 on interface "
    isValidWindowsLanGateway
    revokesReadiness
    tapNegotiation_.reset)

# A literal opening bracket is not a valid standalone CMake list item; keep
# these exact DCO framing comparisons outside the IN LISTS helper above.
string(FIND "${readiness_source}" "DcoOpenedPrefix = \"ovpn-dco device [\"" dco_prefix)
string(FIND "${readiness_source}" "consumePrefix(body, alias) && body == \"] opened\"" dco_exact_alias)
if(dco_prefix EQUAL -1 OR dco_exact_alias EQUAL -1)
    message(FATAL_ERROR "DCO readiness lost its exact owned-alias open grammar")
endif()

require_contains("${readiness_tests}" "DCO/TAP readiness negative regression"
    dcoRequiresExactOwnedAliasAndOrderedInitialization
    tapBindsExactGuidAndNet30BeforeInitialization
    malformedFramesCannotAssertReadiness
    onlyInfoAndExactSuccessBodiesArePositive
    tapRejectsMalformedAndForeignNegotiation
    restartFatalAndPipeResetRequireNewBinding
    driverAndAliasConfigurationAreBounded)

require_contains("${renderer_source}" "OpenVPN protected renderer"
    "dev tun\\ndev-node "
    "append(output, windowsAlias)"
    "!safeAlias(windowsAlias)"
    "route-nopull"
    "script-security 1"
    "auth-retry nointeract"
    "auth-nocache"
    "remote-cert-tls server"
    "verify-x509-name"
    "tls-version-min 1.2"
    "data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305"
    "allow-compression no"
    "route "
    "net_gateway"
    "<auth-user-pass>")

require_contains("${service_source}" "Windows OpenVPN composition"
    DEVOUR_OPENVPN_WINDOWS_SHA256
    DEVOUR_OPENVPN_WINDOWS_LIBCRYPTO_SHA256
    DEVOUR_OPENVPN_WINDOWS_LIBSSL_SHA256
    DEVOUR_OPENVPN_WINDOWS_PKCS11_SHA256
    DEVOUR_OPENVPN_WINDOWS_VCRUNTIME_SHA256
    EnableOpenVpn
    OpenVpnExecutablePath
    OpenVpnExecutableSha256
    OpenVpnLibCryptoSha256
    OpenVpnLibSslSha256
    OpenVpnPkcs11HelperSha256
    OpenVpnVcRuntimeSha256
    WindowsOpenVpnRuntime
    OpenVpnAdapter
    ProtocolEngineKind::OpenVpn
    windowsOpenVpnAdapterGuid
    openvpn-network
    DevourOpenVPNLAN
    openvpn-lan-network
    OpenVpnLanSession
    openVpnLanCommandsOnly
    "-lan"
    "lanRuntime.lanOnly = true"
    "lanRuntime.driver = devour::agent::WindowsOpenVpnDriver::TapWindows6"
    readRegistryOpenVpnOwnedGuid
    OpenVpnAdapterGuid
    OpenVpnLanAdapterGuid
    "ownedLanGuid != lanGuid || ownedPrimaryGuid != openVpnGuid"
    supportedProtocolCodes)

require_contains("${provision_source}" "Windows OpenVPN provisioning"
    EnableOpenVpn
    Test-OpenVpnBundle
    Install-OpenVpnEngine
    ROVPN001
    OpenVPN,Drivers.OvpnDco,Drivers.TAPWindows6
    tapDriverVersion
    9.27.0.0
    Get-OpenVpnAdapterDriverContract
    Assert-OpenVpnLanDhcp
    "Existing owned LAN TAP adapter has DHCP disabled"
    Assert-OpenVpnInstallCompatibility
    Test-OpenVpnLegacyNsisInstallation
    Registry64
    "root\\tap0901"
    DevourOpenVPN
    DevourOpenVPNLAN
    OpenVpnAdapterGuid
    OpenVpnLanAdapterGuid
    Ensure-OpenVpnAdapters
    Get-OwnedOpenVpnAdapterGuid
    Assert-OpenVpnAdapterIdentity
    "Refusing to adopt an unrecorded or conflicting"
    "Primary and LAN OpenVPN adapters must have independent owned GUIDs."
    "retained ownership for retry."
    OpenVpnExecutablePath
    OpenVpnExecutableSha256
    OpenVpnLibCryptoSha256
    OpenVpnLibSslSha256
    OpenVpnPkcs11HelperSha256
    OpenVpnVcRuntimeSha256
    INHERITED_ANONYMOUS_STDIN_PIPE
    NEGOTIATED_IPV4_ADOPTED_JOURNALED_IPHELPER_WFP
    Remove-OpenVpnAdapter
    Remove-OpenVpnAdapters
    "Left the shared machine-wide OpenVPN MSI installed on purpose."
    Set-RestrictedRegistryAcl)

require_contains("${verifier_source}" "Windows OpenVPN verifier"
    OpenVpnInstaller
    OpenVpnManifest
    DEVOUR_WINDOWS_OPENVPN_INSTALLER
    DEVOUR_WINDOWS_OPENVPN_MANIFEST
    engines/openvpn/OpenVPN-2.7.5-I001-amd64.msi
    engines/openvpn/openvpn.manifest.json
    ROVPN001)

require_contains("${fetch_source}" "OpenVPN dependency fetch"
    20a9b2831cc3be26c250caf60891c230f3bf3e1e7bd6e17b4e182f166026377a
    49ff9582d272bc72f39dab8d34e092508d6900557c6d5309c118b26b7033394f
    32BF9F103192726DAA416FEF348066E5F2D831CF
    OpenVPN,Drivers.OvpnDco,Drivers.TAPWindows6
    tapDriverVersion
    9.27.0.0
    INHERITED_ANONYMOUS_STDIN_PIPE
    JOB_OBJECT_KILL_ON_CLOSE_GRACEFUL_SERVICE_EVENT
    NEGOTIATED_IPV4_ADOPTED_JOURNALED_IPHELPER_WFP
    ENGINE_INSTALLER_VERIFIED_NOT_LIVE_ACCEPTED)

require_contains("${pins_source}" "OpenVPN engine pins"
    DEVOUR_OPENVPN_TAG
    DEVOUR_OPENVPN_COMMIT
    DEVOUR_OPENVPN_TREE
    DEVOUR_OPENVPN_WINDOWS_AMD64_MSI_SHA256
    DEVOUR_OPENVPN_WINDOWS_EXECUTABLE_SHA256
    DEVOUR_OPENVPN_WINDOWS_DCO_VERSION
    DEVOUR_OPENVPN_WINDOWS_TAP_DRIVER_VERSION)

require_contains("${cmake_source}" "OpenVPN build/package graph"
    WindowsOpenVpnRuntime.cpp
    WindowsOpenVpnRuntimeTests.cpp
    DEVOUR_WINDOWS_OPENVPN_CONFIGURED
    DEVOUR_WINDOWS_OPENVPN_INSTALLER
    engines/openvpn)

string(FIND "${service_source}"
    "supportedProtocols = {\"openvpn\"}" hardcoded_protocol)
if(NOT hardcoded_protocol EQUAL -1)
    message(FATAL_ERROR
        "Windows agent hardcodes OpenVPN capability instead of deriving the live adapter registry")
endif()

message(STATUS
    "Windows OpenVPN runtime/renderer/composition/package contract PASS")
