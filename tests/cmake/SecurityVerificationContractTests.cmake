cmake_minimum_required(VERSION 3.25)

if(NOT DEFINED DEVOUR_SOURCE_DIR OR
   NOT IS_DIRECTORY "${DEVOUR_SOURCE_DIR}")
    message(FATAL_ERROR "DEVOUR_SOURCE_DIR must name the repository root")
endif()

set(pins "${DEVOUR_SOURCE_DIR}/security/supply-chain-pins.env")
set(static_verifier
    "${DEVOUR_SOURCE_DIR}/scripts/verify-static-analysis.ps1")
set(security_verifier
    "${DEVOUR_SOURCE_DIR}/scripts/verify-release-security.sh")
set(desktop_verifier
    "${DEVOUR_SOURCE_DIR}/scripts/verify-unix-desktop.cmake")
set(ios_verifier
    "${DEVOUR_SOURCE_DIR}/scripts/verify-ios.cmake")
set(android_signing_verifier
    "${DEVOUR_SOURCE_DIR}/scripts/verify-android-signing.ps1")
set(windows_signing_verifier
    "${DEVOUR_SOURCE_DIR}/scripts/verify-windows-authenticode-signing.ps1")
set(workflow
    "${DEVOUR_SOURCE_DIR}/.github/workflows/cross-platform-release-proof.yml")
foreach(required_file IN ITEMS
        "${pins}" "${static_verifier}" "${security_verifier}"
        "${desktop_verifier}" "${ios_verifier}"
        "${android_signing_verifier}" "${windows_signing_verifier}"
        "${workflow}")
    if(NOT EXISTS "${required_file}" OR IS_DIRECTORY "${required_file}")
        message(FATAL_ERROR "Security contract input is missing: ${required_file}")
    endif()
endforeach()

file(READ "${windows_signing_verifier}" windows_signing_text)
foreach(required_windows_signing_gate IN ITEMS
        "Get-AuthenticodeSignature"
        "SignatureType"
        "ExpectedUnsignedZipSha256"
        "Audited unsigned Windows ZIP SHA-256 changed before verification"
        "signtool.exe"
        "TimeStamperCertificate"
        "1.3.6.1.5.5.7.3.3"
        "certificateSha256"
        "timestampCertificateSha256"
        "SignTool verification"
        "'/pa', '/all', '/tw', '/v'"
        "2:10.0.19041.0"
        "ValidateSet('Agent', 'Final')"
        "bin/Devour.exe"
        "bin/devour-vpn-agent.exe"
        "provision-agent.ps1"
        "devour.windows-agent-signing-proof.v1"
        "devour.windows-signing-proof.v2"
        "EXACT_AGENT_SHA256_COMPILED_INTO_CLIENT"
        "SIGNED_AGENT_BYTES_READY_FOR_CLIENT_IDENTITY_BINDING"
        "AGENT_BOUND_AUTHENTICODE_SHA256_RFC3161_IDENTITY_ACCEPTED"
        "RBWSA004 PASS"
        "RBWSF004 PASS")
    string(FIND "${windows_signing_text}" "${required_windows_signing_gate}"
        windows_signing_index)
    if(windows_signing_index LESS 0)
        message(FATAL_ERROR
            "Windows signing verifier lost ${required_windows_signing_gate}")
    endif()
endforeach()

file(READ "${android_signing_verifier}" android_signing_text)
foreach(required_android_signing_gate IN ITEMS
        "env:\$StorePasswordEnvironmentVariable"
        "env:\$KeyPasswordEnvironmentVariable"
        "-storepass:env"
        "-keypass:env"
        "--min-sdk-version', '28'"
        "--v1-signing-enabled', 'false'"
        "--v2-signing-enabled', 'true'"
        "--v3-signing-enabled', 'true'"
        "ExpectedCertificateSha256"
        "devour.android-signing-proof.v1"
        "SIGNED_ARTIFACT_IDENTITY_VERIFIED_NOT_PLAY_ACCEPTANCE")
    string(FIND "${android_signing_text}" "${required_android_signing_gate}"
        signing_index)
    if(signing_index LESS 0)
        message(FATAL_ERROR
            "Android signing verifier lost ${required_android_signing_gate}")
    endif()
endforeach()
foreach(forbidden_android_signing_gate IN ITEMS
        "--ks-pass', 'pass:"
        "-storepass', \$env:"
        "-keypass', \$env:")
    string(FIND "${android_signing_text}" "${forbidden_android_signing_gate}"
        signing_index)
    if(NOT signing_index LESS 0)
        message(FATAL_ERROR
            "Android signing verifier exposes command-line secret material")
    endif()
endforeach()

file(READ "${pins}" pins_text)
foreach(required_pin IN ITEMS
        "DEVOUR_SYFT_VERSION=1.50.0"
        "DEVOUR_SYFT_ASSET_SHA256=bf7b29ff57f06da30918266a0e1c2885a8f99784798d1bdb1628886aa015d788"
        "DEVOUR_SYFT_BINARY_SHA256=22f2b95baf524d45ad16b0ad5cdeb200c4b8a816493768cec50e4682b1f24b0e"
        "DEVOUR_GRYPE_VERSION=0.117.0"
        "DEVOUR_GRYPE_ASSET_SHA256=38525dab1e06f162ebaa02f94d82d1f807076b011a44180cf2777edf1a7b9c26"
        "DEVOUR_GRYPE_BINARY_SHA256=b0b47eded8a2a69eeea216c9f6b227d4c4969e2da9fae19eecfe8746979f5ea3"
        "DEVOUR_GRYPE_DB_SCHEMA=v6.1.9"
        "DEVOUR_GRYPE_DB_BUILT=2026-08-19T06:16:13Z"
        "DEVOUR_GRYPE_DB_SHA256=57afa366cb676a2dc848b401516d5fa07fd1c259619735c5b348f9e67930091f"
        "DEVOUR_GRYPE_FAIL_SEVERITY=high")
    string(FIND "${pins_text}" "${required_pin}" pin_index)
    if(pin_index LESS 0)
        message(FATAL_ERROR "Supply-chain pins lost ${required_pin}")
    endif()
endforeach()

file(READ "${static_verifier}" static_text)
foreach(required_static_gate IN ITEMS
        "ExpectedVersion = '22.1.3'"
        "compile_commands.json"
        "\\s+/pathmap:[^\\s]+"
        "clang-analyzer-*"
        "-clang-analyzer-optin.core.EnumCastOutOfRange"
        "--warnings-as-errors=clang-analyzer-*"
        "MinimumTranslationUnits = 100")
    string(FIND "${static_text}" "${required_static_gate}" gate_index)
    if(gate_index LESS 0)
        message(FATAL_ERROR "Static-analysis verifier lost ${required_static_gate}")
    endif()
endforeach()

file(READ "${security_verifier}" security_text)
foreach(required_security_gate IN ITEMS
        "DEVOUR_SYFT_BINARY_SHA256"
        "DEVOUR_GRYPE_BINARY_SHA256"
        "DEVOUR_GRYPE_DB_SHA256"
        "Devour.spdx.json"
        "Devour.release-materials.json"
        "SYFT_GOLANG_CAPTURE_SYMBOLS=all"
        "--override-default-catalogers binary"
        "spdx-json@2.3"
        "GRYPE_DB_AUTO_UPDATE=false"
        "--fail-on \"$DEVOUR_GRYPE_FAIL_SEVERITY\""
        "FAIL_FINDINGS_AT_OR_ABOVE_THRESHOLD"
        "devour.release-security.v1")
    string(FIND "${security_text}" "${required_security_gate}" gate_index)
    if(gate_index LESS 0)
        message(FATAL_ERROR "Release-security verifier lost ${required_security_gate}")
    endif()
endforeach()
string(FIND "${security_text}" "--only-fixed" weakened_gate_index)
if(NOT weakened_gate_index LESS 0)
    message(FATAL_ERROR "Release-security gate must not ignore unfixed findings")
endif()

file(READ "${desktop_verifier}" desktop_verifier_text)
foreach(required_macos_payload_gate IN ITEMS
        "\${package_stem}.security-input.tar.gz"
        "macOS final-DMG security input"
        "WORKING_DIRECTORY \"\${mount_root}\"")
    string(FIND "${desktop_verifier_text}" "${required_macos_payload_gate}"
        payload_index)
    if(payload_index LESS 0)
        message(FATAL_ERROR
            "macOS verifier lost ${required_macos_payload_gate}")
    endif()
endforeach()

file(READ "${ios_verifier}" ios_verifier_text)
foreach(required_ios_payload_gate IN ITEMS
        "Devour-\${release_version}-\${DEVOUR_IOS_SDK}.security-input.tar.gz"
        "iOS application security input"
        "WORKING_DIRECTORY \"\${application_bundle_parent}\"")
    string(FIND "${ios_verifier_text}" "${required_ios_payload_gate}"
        payload_index)
    if(payload_index LESS 0)
        message(FATAL_ERROR
            "iOS verifier lost ${required_ios_payload_gate}")
    endif()
endforeach()

file(READ "${workflow}" workflow_text)
foreach(required_workflow_gate IN ITEMS
        "verify-static-analysis.ps1"
        "verify-release-security.sh"
        "DEVOUR_CI_SYFT"
        "DEVOUR_CI_GRYPE"
        "DEVOUR_CI_GRYPE_DB_ARCHIVE"
        "linux-\${{ matrix.arch }}-security-reports"
        "out/security/linux-\${{ matrix.arch }}"
        "name: Windows privileged-agent signing phase"
        "needs: windows-x64"
        "name: windows-x64-agent-signing-seed"
        "name: windows-x64-signed-agent-seed"
        "-Phase Agent"
        "name: Windows signed-agent-bound client build"
        "needs: windows-agent-signing"
        "-SignedAgentExecutable"
        "name: windows-x64-agent-bound-unsigned-client-proof"
        "name: Windows package security gate"
        "needs: windows-agent-bound"
        "Devour-*-Windows-AMD64.zip.sha256"
        "sha256sum --check"
        "out/security/windows-x64"
        "windows-x64-security-reports"
        "name: Windows Authenticode signing handoff"
        "needs: windows-security"
        "environment: windows-production-signing"
        "DEVOUR_CI_WINDOWS_PACKAGE_SIGNER"
        "DEVOUR_CI_WINDOWS_SIGNTOOL"
        "DEVOUR_WINDOWS_CODE_SIGNING_CERT_SHA256"
        "DEVOUR_WINDOWS_RFC3161_TIMESTAMP_URL"
        "verify-windows-authenticode-signing.ps1"
        "-ExpectedUnsignedZipSha256"
        "-Phase Final"
        "windows-x64-signed-release-candidate"
        "name: Linux APT repository signing handoff"
        "needs: linux"
        "environment: linux-production-signing"
        "DEVOUR_CI_LINUX_REPOSITORY_SIGNER"
        "DEVOUR_CI_LINUX_REPOSITORY_PUBLIC_KEYRING"
        "DEVOUR_LINUX_REPOSITORY_SIGNING_FINGERPRINT"
        "verify-linux-apt-repository.sh"
        "linux-signed-apt-repository-candidate"
        "name: Android package security gate"
        "needs: android"
        "pattern: android-*-unsigned-release-proof"
        "digest-mismatch: error"
        "android-package-security-reports"
        "out/security/android-\${abi}-apk"
        "out/security/android-\${abi}-aab"
        "name: Android production-signing handoff"
        "needs: android-security"
        "environment: android-production-signing"
        "secrets.DEVOUR_ANDROID_KEYSTORE_PASSWORD"
        "secrets.DEVOUR_ANDROID_KEY_PASSWORD"
        "DEVOUR_CI_ANDROID_UPLOAD_KEYSTORE"
        "verify-android-signing.ps1"
        "name: android-signed-release-candidates"
        "name: Apple package payload security gate"
        "needs: [macos, ios]"
        "pattern: macos-*-unsigned-release-proof"
        "pattern: ios-*-unsigned-release-proof"
        "Devour-*.security-input.tar.gz.sha256"
        "out/security/apple-$proof"
        "apple-package-security-reports")
    string(FIND "${workflow_text}" "${required_workflow_gate}" workflow_index)
    if(workflow_index LESS 0)
        message(FATAL_ERROR "Release workflow lost ${required_workflow_gate}")
    endif()
endforeach()

message(STATUS "Security verification contract passed")
