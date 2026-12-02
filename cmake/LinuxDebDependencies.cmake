include_guard(GLOBAL)

# These stable system ABI names remain external; all other ELF libraries are
# copied recursively by LinuxRuntimeClosure.cmake and verified on the payload.
set(DEVOUR_LINUX_DEB_SYSTEM_DEPENDENCIES
    dbus init-system-helpers libdbus-1-3 libsystemd0 libegl1 libgl1
    libwayland-client0 libwayland-cursor0 libwayland-egl1 libx11-6 libx11-xcb1
    libxcb1 libxcb-cursor0 libxcb-glx0 libxcb-icccm4 libxcb-image0
    libxcb-keysyms1 libxcb-randr0 libxcb-render0 libxcb-render-util0
    libxcb-shape0 libxcb-shm0 libxcb-sync1 libxcb-xfixes0 libxcb-xkb1
    libxkbcommon0 libxkbcommon-x11-0 iproute2 nftables systemd)

function(devour_validate_linux_deb_dependencies dependencies)
    string(REPLACE "," ";" clauses "${dependencies}")
    set(standalone_names)
    set(normalized)
    foreach(clause IN LISTS clauses)
        string(STRIP "${clause}" clause)
        string(REGEX REPLACE "[ \t]+" " " clause "${clause}")
        list(APPEND normalized "${clause}")
        if(NOT clause MATCHES "[|]")
            string(REGEX MATCH "^[a-z0-9][a-z0-9+.-]*" name "${clause}")
            list(APPEND standalone_names "${name}")
        endif()
        if(clause MATCHES "^libc6 \\(>= ([0-9.]+)\\)$" AND CMAKE_MATCH_1 VERSION_GREATER "2.35")
            message(FATAL_ERROR "Linux DEB dependency raises the glibc floor above 2.35: ${clause}")
        endif()
    endforeach()
    foreach(required IN LISTS DEVOUR_LINUX_DEB_SYSTEM_DEPENDENCIES)
        if(NOT required IN_LIST standalone_names)
            message(FATAL_ERROR "Linux DEB dependency field lost required system dependency ${required}: ${dependencies}")
        endif()
    endforeach()
    # Jammy's systemd 249 carries resolved itself; Debian12/13 and Noble use a
    # separate package. The old <<253 also admitted Debian12 without a resolver.
    # Lifecycle credentials require a real desktop Secret Service provider;
    # D-Bus and bundled client libraries cannot supply that service themselves.
    foreach(required_clause IN ITEMS "libc6 (>= 2.35)" "init-system-helpers (>= 1.62)"
            "polkitd | policykit-1" "systemd-resolved | systemd (<< 250)"
            "gnome-keyring | keepassxc")
        if(NOT required_clause IN_LIST normalized)
            message(FATAL_ERROR "Linux DEB dependency field lost required clause ${required_clause}: ${dependencies}")
        endif()
    endforeach()
    foreach(clause IN LISTS normalized)
        if(clause MATCHES "^(libstdc[+][+]6|libgcc-s1|libssl3(t64)?|libcrypto3(t64)?|libbrotli1|libfontconfig1|libfreetype6|libglib2[.]0-0(t64)?|libgssapi-krb5-2|libpcre2-(8|16)-0|libpng16-16(t64)?|libsecret-1-0|libnftables1|libnftnl11|libmnl0)( |$)")
            message(FATAL_ERROR "Linux DEB must use its bundled runtime instead of a direct distro dependency: ${clause}")
        endif()
    endforeach()
endfunction()
