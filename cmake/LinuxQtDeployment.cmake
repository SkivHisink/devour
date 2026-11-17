include_guard(GLOBAL)

# Qt 6.11 reads this resource before an executable-adjacent qt.conf. Both
# executables are one directory below the package prefix (bin and libexec).
# Do this before the privileged-agent identity hash is measured.
function(devour_embed_linux_qt_conf target)
    if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux" OR NOT TARGET "${target}")
        message(FATAL_ERROR "Private Linux Qt configuration requires a Linux executable target")
    endif()
    set(config_dir "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../packaging/linux")
    string(MAKE_C_IDENTIFIER "${target}_private_qt_conf" resource_name)
    qt_add_resources("${target}" "${resource_name}"
        PREFIX "/qt/etc"
        BASE "${config_dir}"
        FILES "${config_dir}/qt.conf")
endfunction()

# The higher-level QML app helper writes bin/qt.conf unconditionally on Linux
# and accepts no directory overrides in Qt 6.11. Use its documented low-level
# deployment API to keep all shared runtime files private to Devour instead.
# Global CMAKE_INSTALL_LIBDIR stays lib: systemd's unit belongs in lib/systemd.
function(devour_generate_linux_qt_deploy_script target output)
    if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux" OR NOT TARGET "${target}")
        message(FATAL_ERROR "Private Linux Qt deployment requires a Linux executable target")
    endif()
    set(DEVOUR_LINUX_DEPLOY_TARGET "${target}")
    file(READ "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/LinuxQtDeploy.cmake.in" template)
    string(CONFIGURE "${template}" content @ONLY)
    # Qt 6.11's versionless wrapper is a macro forwarding unquoted ${ARGV}.
    # It splits semicolons in CONTENT and expands install-time variables while
    # configuring. Call the PARSE_ARGV function directly to preserve the script.
    qt6_generate_deploy_script(TARGET "${target}"
        OUTPUT_SCRIPT generated_script CONTENT "${content}")
    set("${output}" "${generated_script}" PARENT_SCOPE)
endfunction()
