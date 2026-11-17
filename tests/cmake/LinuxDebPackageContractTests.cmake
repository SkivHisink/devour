cmake_minimum_required(VERSION 3.25)

if(NOT DEFINED DEVOUR_SOURCE_DIR OR NOT IS_DIRECTORY "${DEVOUR_SOURCE_DIR}")
    message(FATAL_ERROR "DEVOUR_SOURCE_DIR must name the repository root")
endif()

file(READ "${DEVOUR_SOURCE_DIR}/CMakeLists.txt" root_cmake)
foreach(required_policy IN ITEMS
        "CPACK_GENERATOR \"TGZ;DEB\""
        CPACK_DEBIAN_PACKAGE_NAME
        CPACK_DEBIAN_PACKAGE_MAINTAINER
        CPACK_DEBIAN_PACKAGE_HOMEPAGE
        CPACK_DEBIAN_PACKAGE_RELEASE
        "CPACK_DEBIAN_FILE_NAME \"DEB-DEFAULT\""
        CPACK_DEBIAN_PACKAGE_SHLIBDEPS
        CPACK_DEBIAN_PACKAGE_DEPENDS
        "libc6 (>= 2.35)"
        "polkitd | policykit-1"
        "systemd-resolved | systemd (<< 250)"
        "gnome-keyring | keepassxc"
        CPACK_DEBIAN_PACKAGE_CONTROL_EXTRA
        CPACK_DEBIAN_PACKAGE_CONTROL_STRICT_PERMISSION
        app.devour.client.desktop)
    string(FIND "${root_cmake}" "${required_policy}" policy_index)
    if(policy_index LESS 0)
        message(FATAL_ERROR "Linux DEB policy lost '${required_policy}'")
    endif()
endforeach()

# Libraries outside the owner's system ABI exceptions are package-owned.
# Keep the external dependencies and actual recursive bundling policy visible.
foreach(required_runtime_dependency IN ITEMS
        libdbus-1-3 libsystemd0 libegl1 libgl1
        libwayland-client0
        libwayland-cursor0 libwayland-egl1 libx11-6 libx11-xcb1 libxcb1
        libxcb-cursor0 libxcb-glx0 libxcb-icccm4 libxcb-image0
        libxcb-keysyms1 libxcb-randr0 libxcb-render0 libxcb-render-util0
        libxcb-shape0 libxcb-shm0 libxcb-sync1 libxcb-xfixes0 libxcb-xkb1
        libxkbcommon0 libxkbcommon-x11-0 systemd-resolved)
    string(FIND "${root_cmake}" "${required_runtime_dependency}"
        runtime_dependency_index)
    if(runtime_dependency_index LESS 0)
        message(FATAL_ERROR
            "Linux DEB runtime dependency lost '${required_runtime_dependency}'")
    endif()
endforeach()

foreach(required_file IN ITEMS
        linux/applications/app.devour.client.desktop
        packaging/linux/deb/postinst
        packaging/linux/deb/prerm
        packaging/linux/deb/postrm
        cmake/LinuxQtRuntimePrune.cmake.in
        cmake/LinuxRuntimeClosure.cmake
        cmake/LinuxDebDependencies.cmake
        cmake/LinuxQtDeployment.cmake
        cmake/LinuxQtDeploy.cmake.in
        packaging/linux/qt.conf
        docker/linux-runtime-acceptance.Dockerfile
        scripts/audit-linux-deb.cmake
        scripts/verify-linux-deb-lifecycle.sh
        scripts/verify-linux-apt-repository.sh
        scripts/verify-linux-runtime-matrix.sh)
    if(NOT EXISTS "${DEVOUR_SOURCE_DIR}/${required_file}")
        message(FATAL_ERROR "Linux DEB contract file is missing: ${required_file}")
    endif()
endforeach()

file(READ "${DEVOUR_SOURCE_DIR}/scripts/verify-linux-apt-repository.sh"
    repository_verifier)
foreach(required_repository_contract IN ITEMS
        "InRelease"
        "Release.gpg"
        "VALIDSIG"
        "Acquire-By-Hash"
        "by-hash/SHA256"
        "Valid-Until"
        "SHA256"
        "Packages.gz"
        "apt-get"
        "Acquire::AllowInsecureRepositories=false"
        "Acquire::Check-Valid-Until=true"
        "RBAR0004 PASS")
    string(FIND "${repository_verifier}" "${required_repository_contract}"
        repository_contract_index)
    if(repository_contract_index LESS 0)
        message(FATAL_ERROR
            "Linux APT repository verifier lost '${required_repository_contract}'")
    endif()
endforeach()

file(READ "${DEVOUR_SOURCE_DIR}/scripts/verify-linux-runtime-matrix.sh"
    runtime_matrix)
foreach(required_matrix_contract IN ITEMS
        "uname -m"
        "x86_64"
        "docker info"
        "zstd"
        "--privileged"
        "DEVOUR_LINUX_DEB_LIFECYCLE_CONTAINER=1"
        "DEVOUR_LINUX_ACCEPTANCE_CONTAINER=1"
        "verify-linux-deb-lifecycle.sh"
        "verify-linux-privileged-runtime.sh"
        "RBLP0001-RBLP0007"
        "RBLA0001-RBLA0021"
        "ubuntu@sha256:3b06811b2afd352be909dd088a004166d665dc76d38b13eada33522a9d915c6f"
        "ubuntu@sha256:561618e2c15bf2397621dd04f96926663a3b5616c189cf7e38db7e82f5c538ea")
    string(FIND "${runtime_matrix}" "${required_matrix_contract}"
        runtime_matrix_index)
    if(runtime_matrix_index LESS 0)
        message(FATAL_ERROR
            "Linux runtime matrix lost '${required_matrix_contract}'")
    endif()
endforeach()

file(READ
    "${DEVOUR_SOURCE_DIR}/docker/linux-runtime-acceptance.Dockerfile"
    runtime_acceptance_dockerfile)
foreach(required_base_contract IN ITEMS
        "ARG DEVOUR_UBUNTU_BASE="
        "FROM \${DEVOUR_UBUNTU_BASE}"
        "apt-cache show systemd-resolved"
        "resolved_package=systemd-resolved"
        "ubuntu@sha256:3b06811b2afd352be909dd088a004166d665dc76d38b13eada33522a9d915c6f")
    string(FIND "${runtime_acceptance_dockerfile}"
        "${required_base_contract}" base_contract_index)
    if(base_contract_index LESS 0)
        message(FATAL_ERROR
            "Linux runtime image lost pinned baseline contract '${required_base_contract}'")
    endif()
endforeach()
foreach(required_runtime_dependency IN ITEMS
        libbrotli1 libdbus-1-3 libegl1 libfontconfig1 libfreetype6 libgl1
        libglib2.0-0 libgssapi-krb5-2 libpcre2-16-0 libpng16-16
        libwayland-client0
        libwayland-cursor0 libwayland-egl1 libx11-6 libx11-xcb1 libxcb1
        libxcb-cursor0 libxcb-glx0 libxcb-icccm4 libxcb-image0
        libxcb-keysyms1 libxcb-randr0 libxcb-render0 libxcb-render-util0
        libxcb-shape0 libxcb-shm0 libxcb-sync1 libxcb-xfixes0 libxcb-xkb1
        libxkbcommon0 libxkbcommon-x11-0 systemd-resolved)
    string(FIND "${runtime_acceptance_dockerfile}"
        "${required_runtime_dependency}" runtime_image_dependency_index)
    if(runtime_image_dependency_index LESS 0)
        message(FATAL_ERROR
            "Linux runtime image dependency lost '${required_runtime_dependency}'")
    endif()
endforeach()
string(FIND "${runtime_acceptance_dockerfile}"
    "rm -f /usr/sbin/policy-rc.d" policy_rc_d_removal_index)
if(policy_rc_d_removal_index LESS 0)
    message(FATAL_ERROR
        "Linux systemd lifecycle image retained the service-start suppression policy")
endif()

file(READ "${DEVOUR_SOURCE_DIR}/cmake/LinuxQtRuntimePrune.cmake.in"
    runtime_prune)
if(runtime_prune MATCHES "@CMAKE_INSTALL_PREFIX@" OR
   NOT runtime_prune MATCHES "[$][{]CMAKE_INSTALL_PREFIX[}]")
    message(FATAL_ERROR
        "Linux Qt runtime prune must resolve CMAKE_INSTALL_PREFIX at install time")
endif()
foreach(forbidden_optional_payload IN ITEMS
        "plugins/imageformats/libqtiff.so"
        "plugins/platformthemes/libqgtk3.so"
        "plugins/qmltooling")
    string(FIND "${runtime_prune}" "${forbidden_optional_payload}"
        prune_index)
    if(prune_index LESS 0)
        message(FATAL_ERROR
            "Linux Qt runtime prune lost '${forbidden_optional_payload}'")
    endif()
endforeach()

file(READ "${DEVOUR_SOURCE_DIR}/packaging/linux/deb/postinst" postinst)
foreach(required_postinst IN ITEMS
        "#!/bin/sh\nset -e"
        "deb-systemd-helper --quiet was-enabled"
        "deb-systemd-helper enable"
        "deb-systemd-helper update-state"
        "deb-systemd-invoke restart"
        "deb-systemd-invoke start")
    string(FIND "${postinst}" "${required_postinst}" token_index)
    if(token_index LESS 0)
        message(FATAL_ERROR "Linux DEB postinst lost '${required_postinst}'")
    endif()
endforeach()

file(READ "${DEVOUR_SOURCE_DIR}/packaging/linux/deb/prerm" prerm)
string(FIND "${prerm}" "deb-systemd-invoke stop" prerm_stop_index)
if(prerm_stop_index LESS 0)
    message(FATAL_ERROR "Linux DEB prerm lost fail-closed service stop")
endif()

file(READ "${DEVOUR_SOURCE_DIR}/packaging/linux/deb/postrm" postrm)
foreach(required_postrm IN ITEMS
        "deb-systemd-helper purge"
        "rm -rf -- /var/lib/devour-vpn")
    string(FIND "${postrm}" "${required_postrm}" token_index)
    if(token_index LESS 0)
        message(FATAL_ERROR "Linux DEB postrm lost '${required_postrm}'")
    endif()
endforeach()

file(READ
    "${DEVOUR_SOURCE_DIR}/linux/applications/app.devour.client.desktop"
    desktop_entry)
foreach(required_desktop_field IN ITEMS
        "[Desktop Entry]" "Type=Application" "Exec=Devour"
        "TryExec=Devour" "Icon=network-vpn" "Terminal=false"
        "Categories=Network;Security;")
    string(FIND "${desktop_entry}" "${required_desktop_field}" field_index)
    if(field_index LESS 0)
        message(FATAL_ERROR
            "Linux desktop entry lost '${required_desktop_field}'")
    endif()
endforeach()

file(READ "${DEVOUR_SOURCE_DIR}/scripts/audit-linux-deb.cmake" deb_audit)
foreach(required_runtime_payload IN ITEMS
        "Qt6::QOffscreenIntegrationPlugin"
        "plugins/platforms/libqoffscreen.so"
        "plugins/platforms/libqxcb.so"
        "plugins/platforms/libqwayland.so"
        "plugins/tls/libqopensslbackend.so"
        "lib/devour/libssl.so.3"
        "lib/devour/libcrypto.so.3"
        "lib/devour/libnftables.so.1"
        "share/devour/runtime-closure.tsv"
        "qml/QtQuick/Controls/Basic/qmldir")
    string(FIND "${root_cmake}${deb_audit}" "${required_runtime_payload}"
        runtime_payload_index)
    if(runtime_payload_index LESS 0)
        message(FATAL_ERROR
            "Linux package contract lost '${required_runtime_payload}'")
    endif()
endforeach()
foreach(required_audit IN ITEMS
        "dpkg-deb" "Package" "Version" "Architecture" "Depends"
        devour_validate_linux_deb_dependencies
        "linux_deb_checksum_path" "Linux DEB postinst"
        "Linux desktop integration" "DEVOUR_LINUX_AGENT_EXPECTED_SHA256"
        "string(CONCAT linux_deb_summary")
    string(FIND "${deb_audit}" "${required_audit}" audit_index)
    if(audit_index LESS 0)
        message(FATAL_ERROR "Linux DEB audit lost '${required_audit}'")
    endif()
endforeach()

file(READ "${DEVOUR_SOURCE_DIR}/scripts/verify-linux-deb-lifecycle.sh"
    lifecycle)
foreach(required_lifecycle IN ITEMS
        DEVOUR_LINUX_DEB_LIFECYCLE_CONTAINER
        /etc/os-release
        PRETTY_NAME
        acceptance_distribution
        "dpkg -i"
        "dpkg --force-downgrade"
        "dpkg --remove"
        "dpkg --purge"
        "RBLP0007 Linux DEB lifecycle PASS")
    string(FIND "${lifecycle}" "${required_lifecycle}" lifecycle_index)
    if(lifecycle_index LESS 0)
        message(FATAL_ERROR
            "Linux DEB lifecycle proof lost '${required_lifecycle}'")
    endif()
endforeach()

file(READ "${DEVOUR_SOURCE_DIR}/scripts/verify-linux-privileged-runtime.sh"
    privileged_runtime)
foreach(required_distribution_contract IN ITEMS
        /etc/os-release
        PRETTY_NAME
        acceptance_distribution
        distro_label)
    string(FIND "${privileged_runtime}"
        "${required_distribution_contract}" distribution_contract_index)
    if(distribution_contract_index LESS 0)
        message(FATAL_ERROR
            "Linux privileged verifier lost distribution evidence '${required_distribution_contract}'")
    endif()
endforeach()

file(READ
    "${DEVOUR_SOURCE_DIR}/.github/workflows/cross-platform-release-proof.yml"
    workflow)
foreach(required_artifact IN ITEMS "devour_*.deb" "devour_*.deb.sha256")
    string(FIND "${workflow}" "${required_artifact}" artifact_index)
    if(artifact_index LESS 0)
        message(FATAL_ERROR
            "Linux CI artifact retention lost '${required_artifact}'")
    endif()
endforeach()

include("${DEVOUR_SOURCE_DIR}/tests/cmake/LinuxDebDependenciesTests.cmake")
include("${DEVOUR_SOURCE_DIR}/tests/cmake/LinuxQtDeploymentTests.cmake")
include("${DEVOUR_SOURCE_DIR}/tests/cmake/LinuxDebBuildPathPolicyTests.cmake")
message(STATUS "Linux DEB package/lifecycle contract passed")
