cmake_minimum_required(VERSION 3.25)

if(NOT DEFINED DEVOUR_SOURCE_DIR OR
   NOT EXISTS "${DEVOUR_SOURCE_DIR}/app/GitHubReleaseAsset.cpp")
    message(FATAL_ERROR "DEVOUR_SOURCE_DIR must name the repository root")
endif()

file(GLOB_RECURSE source_files LIST_DIRECTORIES false RELATIVE "${DEVOUR_SOURCE_DIR}"
    "${DEVOUR_SOURCE_DIR}/app/*" "${DEVOUR_SOURCE_DIR}/src/*" "${DEVOUR_SOURCE_DIR}/packaging/*")
list(FILTER source_files EXCLUDE REGEX "(^|/)secrets/|(^|/)\\.env($|\\.)|\\.(pfx|key|pem)$")
foreach(source_file IN LISTS source_files)
    file(STRINGS "${DEVOUR_SOURCE_DIR}/${source_file}" parent_process_lines
        REGEX "(PROC_THREAD_ATTRIBUTE_PARENT_PROCESS|PROCESS_CREATE_PROCESS)")
    # The MSI/Setup post-install relaunch has its own interactive-token
    # contract. Allow only the two pre-existing lines in that installer header.
    if(source_file STREQUAL "packaging/windows/InteractiveUserLaunch.h")
        set(existing_lines
            "        Handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_CREATE_PROCESS | SYNCHRONIZE,"
            "        if (!UpdateProcThreadAttribute(value, 0U, PROC_THREAD_ATTRIBUTE_PARENT_PROCESS,")
        if(parent_process_lines STREQUAL existing_lines)
            continue()
        endif()
    endif()
    if(parent_process_lines)
        message(FATAL_ERROR "Unexpected parent-process API use in ${source_file}")
    endif()
endforeach()

file(READ "${DEVOUR_SOURCE_DIR}/app/GitHubReleaseAsset.cpp" update_source)
if(NOT update_source MATCHES
   "PROC_THREAD_ATTRIBUTE_HANDLE_LIST" OR
   NOT update_source MATCHES "WaitForMultipleObjects\\(" OR
   NOT update_source MATCHES "std::stop_callback" OR
   NOT update_source MATCHES "ERROR_CANCELLED \\? GitHubMsiStatus::Cancelled")
    message(FATAL_ERROR "Quit must cancel the wait for elevation while the child retains the verified package handle")
endif()

if(NOT update_source MATCHES [[CreateProcessW\(launcher\.c_str\(\), command\.data\(\),[^;]*&startup\.StartupInfo, &process\)]] OR
   NOT update_source MATCHES [[PROCESS_INFORMATION& process\)]] OR
   NOT update_source MATCHES "PROCESS_INFORMATION process\\{\\};[ \t\r\n]*if \\(!handoff\\(\\[&\\] \\{ return launchInstaller\\(launcher, command, package, process\\);" OR
   NOT update_source MATCHES "const HANDLE waitingFor\\[\\]\\{cancelled, process\\.hProcess\\};[ \t\r\n]*const auto waited = WaitForMultipleObjects\\(2, waitingFor, FALSE, INFINITE\\);")
    message(FATAL_ERROR "The GUI must wait on the launcher child handle returned by CreateProcessW and the Quit event")
endif()

file(READ "${DEVOUR_SOURCE_DIR}/app/ClientUpdateDiscoveryController.cpp" update_controller)
file(READ "${DEVOUR_SOURCE_DIR}/app/main.cpp" gui_source)
file(READ "${DEVOUR_SOURCE_DIR}/qml/App.qml" qml_source)
if(NOT update_source MATCHES "handoff\\(" OR
   NOT gui_source MATCHES "::msiLaunched,[ \t\r\n]*&explicitQuit,[ \t\r\n]*&devour::app::WindowsDesktopQuit::requestInstallerExit" OR
   update_controller MATCHES "writeUpdateResume\\(" OR
   qml_source MATCHES "resumeAfterUpdate")
    message(SEND_ERROR "MSI handoff must exit without owner Stop and leave reconnect authority with the service")
endif()
file(READ "${DEVOUR_SOURCE_DIR}/packaging/windows/DevourMsiGuard.cpp" installer_guard)
file(READ "${DEVOUR_SOURCE_DIR}/packaging/windows/devour-desktop-shortcut.wxs" installer_actions)
if(NOT installer_guard MATCHES "waitForDesktopUpdateExit\\(h\\)" OR
   NOT installer_actions MATCHES "DEVOUR_UPDATE_GUI_PROCESS")
    message(SEND_ERROR "A desktop-launched MSI must wait before it takes files or closes the old desktop")
endif()
if(NOT installer_guard MATCHES "desktopUpdateExitAcknowledged\\(targetSid, identity\\)" OR
   NOT gui_source MATCHES "acknowledgeDesktopUpdateExit\\(\\)")
    message(SEND_ERROR "A timed-out, crashed or abandoned desktop cannot authorize maintenance by its disappearance")
endif()
if(NOT gui_source MATCHES "cancelForQuit\\(\\)" OR
   NOT update_controller MATCHES "void ClientUpdateDiscoveryController::cancelForQuit\\(\\)[^}]*worker_[.]request_stop\\(\\)")
    message(SEND_ERROR "Explicit Quit must cancel the updater within the desktop exit deadline")
endif()
file(READ "${DEVOUR_SOURCE_DIR}/src/client_runtime/ClientOrchestrator.cpp" orchestrator_source)
if(NOT orchestrator_source MATCHES "service_reconnect_pending")
    message(SEND_ERROR "Windows GUI discovery must preserve the owner's pending service reconnect")
endif()

file(READ "${DEVOUR_SOURCE_DIR}/app/cli-launcher/DevourCliMain.cpp" cli_source)
string(FIND "${cli_source}" "int launchGithubMsi(" handoff_begin)
string(FIND "${cli_source}" "// CommandLineToArgvW / CRT quoting rules." handoff_end)
if(handoff_begin LESS 0 OR handoff_end LESS_EQUAL handoff_begin)
    message(FATAL_ERROR "Missing private GitHub MSI launcher")
endif()
math(EXPR handoff_length "${handoff_end} - ${handoff_begin}")
string(SUBSTRING "${cli_source}" "${handoff_begin}" "${handoff_length}" handoff)
if(NOT handoff MATCHES "launch[.]lpVerb = L\"runas\"" OR
   NOT handoff MATCHES "launch[.]fMask = SEE_MASK_NOASYNC" OR
   NOT handoff MATCHES "if \\(sid != expectedSid\\) return ERROR_ACCESS_DENIED" OR
   handoff MATCHES "SEE_MASK_NOCLOSEPROCESS|WaitFor|[.]hProcess" OR
   NOT handoff MATCHES "actual[.]nFileIndexLow != inherited[.]nFileIndexLow" OR
   NOT cli_source MATCHES "return launchGithubMsi\\(widen\\(arguments\\[1\\]\\), widen\\(arguments\\[2\\]\\), widen\\(arguments\\[3\\]\\), widen\\(arguments\\[4\\]\\)\\)")
    message(FATAL_ERROR "The private CLI handoff must match the SID, report the elevation result and exit without waiting for MSI")
endif()

message(STATUS "Windows GitHub MSI launch contract passed")
