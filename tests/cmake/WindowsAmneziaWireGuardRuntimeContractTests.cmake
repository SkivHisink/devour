cmake_minimum_required(VERSION 3.25)

if(NOT DEFINED DEVOUR_SOURCE_DIR OR NOT IS_DIRECTORY "${DEVOUR_SOURCE_DIR}")
    message(FATAL_ERROR "DEVOUR_SOURCE_DIR must name the repository root")
endif()

function(read_required relative_path output)
    set(path "${DEVOUR_SOURCE_DIR}/${relative_path}")
    if(NOT EXISTS "${path}" OR IS_DIRECTORY "${path}")
        message(FATAL_ERROR "Missing AWG runtime contract file ${relative_path}")
    endif()
    file(READ "${path}" contents)
    set(${output} "${contents}" PARENT_SCOPE)
endfunction()

read_required(
    "src/agent/windows/WindowsAmneziaWireGuardRuntime.h"
    runtime_header)
read_required(
    "src/agent/windows/WindowsAmneziaWireGuardRuntime.cpp"
    runtime_source)
read_required(
    "src/agent/windows/WindowsAmneziaWireGuardRuntimeStore.cpp"
    store_source)
read_required(
    "src/agent/windows/WindowsAmneziaWireGuardTunnelLibrary.cpp"
    library_source)
read_required("agent/windows/AgentServiceMain.cpp" service_source)
read_required("scripts/provision-agent.ps1" provision_source)
read_required("CMakeLists.txt" cmake_source)

set(runtime_contract "${runtime_header}${runtime_source}")
foreach(required_runtime IN ITEMS
        WindowsAmneziaWireGuardHelperArgument
        IWindowsAmneziaWireGuardRuntimeStore
        IWindowsAmneziaWireGuardRuntimeApi
        SERVICE_WIN32_OWN_PROCESS
        SERVICE_DEMAND_START
        SERVICE_SID_TYPE_UNRESTRICTED
        LocalSystemSid
        validateExistingService
        helperExecutableSha256
        ProtectedPrefix
        Request
        last_handshake_time_sec
        maximumHandshakeAge
        ConvertInterfaceAliasToLuid
        cleanupFailedStartLocked
        stopAllLocked)
    if(NOT runtime_contract MATCHES "${required_runtime}")
        message(FATAL_ERROR
            "Windows AWG runtime lost fail-closed contract '${required_runtime}'")
    endif()
endforeach()

# Scope this check to the actual helper body; the parent-process preflight is
# insufficient because device state can change before helper process startup.
string(FIND "${runtime_source}"
    "static int runWindowsAmneziaWireGuardTunnelHelperCore(" helper_begin)
string(FIND "${runtime_source}"
    "\nint runWindowsAmneziaWireGuardTunnelHelper(" helper_end)
if(helper_begin LESS 0 OR helper_end LESS_EQUAL helper_begin)
    message(FATAL_ERROR "Unable to isolate the managed AWG helper body")
endif()
math(EXPR helper_length "${helper_end} - ${helper_begin}")
string(SUBSTRING "${runtime_source}" ${helper_begin} ${helper_length} helper_source)

function(helper_start_order_admitted source output)
    string(FIND "${source}" "*sid != LocalSystemSid" owner)
    string(FIND "${source}" "if (!windowsWintunDriverCompatible()) return 28;" gate)
    string(FIND "${source}" "libraryConfiguration.requireAgentManagedFirewall = true;" require_abi)
    string(FIND "${source}" "WindowsAmneziaWireGuardTunnelLibrary library(" load)
    string(FIND "${source}" "if (!library.agentManagedAvailable())" verify_abi)
    string(FIND "${source}" "auto loaded = store.load();" decrypt)
    if(owner GREATER_EQUAL 0 AND gate GREATER owner AND
       require_abi GREATER gate AND load GREATER require_abi AND
       verify_abi GREATER load AND decrypt GREATER verify_abi)
        set(${output} TRUE PARENT_SCOPE)
    else()
        set(${output} FALSE PARENT_SCOPE)
    endif()
endfunction()

helper_start_order_admitted("${helper_source}" helper_order_ok)
if(NOT helper_order_ok)
    message(FATAL_ERROR
        "Managed AWG helper must verify owner and Wintun before loading DLLs, then verify managed ABI before decrypting configuration")
endif()

# Mutation controls keep this source-level safety check honest without loading
# a driver DLL or changing adapters, services, or WFP policy in the test process.
string(REPLACE "if (!windowsWintunDriverCompatible()) return 28;" ""
    helper_without_gate "${helper_source}")
helper_start_order_admitted("${helper_without_gate}" missing_gate_admitted)
string(REPLACE "const auto phase = WindowsManagedAwgPhaseStore::readOnlySnapshot(stateDirectory);"
    "if (!windowsWintunDriverCompatible()) return 28;\n        const auto phase = WindowsManagedAwgPhaseStore::readOnlySnapshot(stateDirectory);"
    helper_old_order "${helper_without_gate}")
helper_start_order_admitted("${helper_old_order}" old_order_admitted)
string(REPLACE "if (!library.agentManagedAvailable())" "if (false)"
    helper_without_abi "${helper_source}")
helper_start_order_admitted("${helper_without_abi}" missing_abi_admitted)
if(missing_gate_admitted OR old_order_admitted OR missing_abi_admitted)
    message(FATAL_ERROR "Managed AWG helper ordering check accepted an unsafe mutation")
endif()

foreach(required_store IN ITEMS
        CryptProtectData
        CryptUnprotectData
        CRYPTPROTECT_UI_FORBIDDEN
        PROTECTED_DACL_SECURITY_INFORMATION
        FILE_FLAG_OPEN_REPARSE_POINT
        atomicWriteFile
        SecureZeroMemory
        amnezia-wireguard-runtime.dpapi)
    if(NOT store_source MATCHES "${required_store}")
        message(FATAL_ERROR
            "Windows AWG DPAPI store lost '${required_store}'")
    endif()
endforeach()

foreach(required_library IN ITEMS
        LoadLibraryExW
        LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR
        WireGuardTunnelService
        fileSha256
        wintunModule
        SecureZeroMemory)
    if(NOT library_source MATCHES "${required_library}")
        message(FATAL_ERROR
            "Windows AWG DLL loader lost '${required_library}'")
    endif()
endforeach()

foreach(required_composition IN ITEMS
        DEVOUR_AMNEZIAWG_WINDOWS_TUNNEL_SHA256
        EnableAmneziaWireGuard
        AmneziaWireGuardDllSha256
        AmneziaWireGuardWintunSha256
        WindowsAmneziaWireGuardRuntime
        AmneziaWireGuardAdapter
        VpnAdapterRegistry
        supportedProtocolCodes
        runWindowsAmneziaWireGuardTunnelHelper
        currentProcessImageSha256)
    if(NOT service_source MATCHES "${required_composition}")
        message(FATAL_ERROR
            "Windows agent lost AWG composition '${required_composition}'")
    endif()
endforeach()

foreach(required_provision IN ITEMS
        EnableAmneziaWireGuard
        PinnedAmneziaWireGuardTunnelSha256
        DevourAmneziaWireGuardTunnel
        AmneziaWireGuardDllPath
        AmneziaWireGuardDllSha256
        AmneziaWireGuardWintunPath
        PinnedAmneziaWireGuardWintunSha256
        Set-RestrictedAcl
        Set-RestrictedRegistryAcl)
    if(NOT provision_source MATCHES "${required_provision}")
        message(FATAL_ERROR
            "Windows provisioning lost AWG gate '${required_provision}'")
    endif()
endforeach()

foreach(required_build IN ITEMS
        WindowsAmneziaWireGuardRuntime.cpp
        WindowsAmneziaWireGuardRuntimeStore.cpp
        WindowsAmneziaWireGuardRuntimeTests.cpp
        WindowsDpapiAmneziaWireGuardRuntimeStoreTests.cpp
        DEVOUR_WINDOWS_AMNEZIAWG_TUNNEL_CONFIGURED
        DEVOUR_WINDOWS_AMNEZIAWG_WINTUN_LIBRARY
        "engines/amneziawg")
    if(NOT cmake_source MATCHES "${required_build}")
        message(FATAL_ERROR
            "Windows AWG build/package graph lost '${required_build}'")
    endif()
endforeach()

if(service_source MATCHES
   "supportedProtocols[ \t\r\n]*=[ \t\r\n]*[{][ \t\r\n]*\"amneziawg\"")
    message(FATAL_ERROR
        "Windows agent hardcodes AWG capability instead of deriving the live adapter registry")
endif()

message(STATUS
    "Windows AmneziaWireGuard runtime/store/composition/package contract PASS")
