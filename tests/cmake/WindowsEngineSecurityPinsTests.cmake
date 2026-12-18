cmake_minimum_required(VERSION 3.25)

if(NOT IS_DIRECTORY "${DEVOUR_SOURCE_DIR}")
    message(FATAL_ERROR "DEVOUR_SOURCE_DIR must name the repository root")
endif()
include("${DEVOUR_SOURCE_DIR}/cmake/ProtocolEnginePins.cmake")
file(READ "${DEVOUR_SOURCE_DIR}/CMakeLists.txt" root_source)
string(REPLACE "\r\n" "\n" root_source "${root_source}")
file(READ "${DEVOUR_SOURCE_DIR}/scripts/provision-agent.ps1" provision_source)
file(READ "${DEVOUR_SOURCE_DIR}/scripts/verify-windows-desktop.ps1" verifier_source)

function(expect_pin name expected)
    if(NOT DEFINED ${name} OR NOT "${${name}}" STREQUAL "${expected}")
        message(FATAL_ERROR "Unexpected security pin ${name}")
    endif()
endfunction()

function(expect_material path bytes_pin sha_pin)
    file(SIZE "${DEVOUR_SOURCE_DIR}/${path}" actual_bytes)
    file(SHA256 "${DEVOUR_SOURCE_DIR}/${path}" actual_sha)
    if(NOT actual_bytes EQUAL ${bytes_pin} OR NOT actual_sha STREQUAL "${${sha_pin}}")
        message(FATAL_ERROR "Security overlay bytes no longer match pins: ${path}")
    endif()
endfunction()

function(require_text source label)
    foreach(required IN LISTS ARGN)
        string(FIND "${source}" "${required}" position)
        if(position LESS 0)
            message(FATAL_ERROR "${label} lost required pin or gate: ${required}")
        endif()
    endforeach()
endfunction()

function(source_section first last output)
    string(FIND "${root_source}" "${first}" first_position)
    string(FIND "${root_source}" "${last}" last_position)
    if(first_position LESS 0 OR NOT first_position LESS last_position)
        message(FATAL_ERROR "Cannot locate exact production engine validation section")
    endif()
    math(EXPR section_length "${last_position} - ${first_position}")
    string(SUBSTRING "${root_source}" ${first_position} ${section_length} section)
    set(${output} "${section}" PARENT_SCOPE)
endfunction()

# This Windows-only remediation must not silently re-pin artifacts that have
# not been rebuilt or accepted on Linux/mobile.
expect_pin(DEVOUR_AMNEZIAWG_GO_TOOLCHAIN_VERSION "go1.25.13")
expect_pin(DEVOUR_AMNEZIAWG_GO_LINUX_AMD64_SHA256 "5ef3d2f690c65c52e6717361cf3e5942238f477ac8901669a55259ccefd70080")
expect_pin(DEVOUR_AMNEZIAWG_GO_LINUX_ARM64_SHA256 "843f5b59990712607887eeaafe2238deb607d3f968a98913921109f8546b3eb8")
expect_pin(DEVOUR_HYSTERIA_DEPENDENCY_PATCH "compress-v1.18.7.patch")
expect_pin(DEVOUR_HYSTERIA_DEPENDENCY_PATCH_SHA256 "e20a80ba6fba0127ea09228c6caabc793719ccc3fb32d58937c6c5eaf65a7ca7")
expect_pin(DEVOUR_HYSTERIA_LINUX_AMD64_SHA256 "91c411e8ba1330570db36285eb72829dcab9270550f675f4d9838c02c56f9841")
expect_pin(DEVOUR_HYSTERIA_LINUX_ARM64_SHA256 "59d455307e061a891b3a7793ba5808a5d87f839b23ba23c76b63e7de12a848d6")
expect_pin(DEVOUR_XRAY_OVERLAY_GO_MOD_SHA256 "bddf3b612a10c786acb25e00ae46e9352ca7af5906ca8b6f0c69baeee29a7197")
expect_pin(DEVOUR_XRAY_OVERLAY_GO_SUM_SHA256 "9101c24f41da77f1390217c8a7e6a4583152549374f51ef0c582ddbc42016e04")
expect_pin(DEVOUR_XRAY_LINUX_AMD64_EXECUTABLE_SHA256 "ae581578901ba4716a03947df7d438af22d20c7899b0ee45e9658c1133453304")
expect_pin(DEVOUR_XRAY_LINUX_ARM64_EXECUTABLE_SHA256 "e816f7893ca3ee657bb9b7109b8a9ba85e8340be08457eae5c18f2594810d9b5")
expect_pin(DEVOUR_SING_BOX_GO_VERSION "1.25.13")
expect_pin(DEVOUR_MOBILE_GO_X_CRYPTO_VERSION "0.53.0")
expect_pin(DEVOUR_MOBILE_GO_EXECUTABLE_SHA256 "3bb20857d8c61715618e4dc1463af5dac56874665dda15093258164a95c9bac6")
message(STATUS "PASS Linux/mobile artifact and toolchain pins preserved")

expect_pin(DEVOUR_AMNEZIAWG_WINDOWS_GO_VERSION "1.26.6")
expect_pin(DEVOUR_AMNEZIAWG_WINDOWS_GO_EXECUTABLE_SHA256 "5abae0d3856b884d6db69855d3ec10d0016ea7b848e5945dfba735107db06103")
expect_pin(DEVOUR_AMNEZIAWG_WINDOWS_X64_TUNNEL_BYTES "5309952")
expect_pin(DEVOUR_AMNEZIAWG_WINDOWS_X64_TUNNEL_SHA256 "c294acd37b1266cc38f241b02d88f9eb89cf359fbbc93797aafc95e1d2b33185")
set(awg_release_mod_sha "d49a0828deab60114788ed133579ed0af5d56f2bd89aec59baca033fabd88a05")
set(awg_release_sum_sha "d4b28ca280bcb22245e60c08996f89509643c28d72ff62998bd76f6345b048d9")
expect_material("packaging/amneziawg-windows-v3-security/security.mod"
    327 awg_release_mod_sha)
expect_material("packaging/amneziawg-windows-v3-security/security.sum"
    2340 awg_release_sum_sha)
require_text("${provision_source}" "AWG provisioner" "${DEVOUR_AMNEZIAWG_WINDOWS_X64_TUNNEL_SHA256}")
require_text("${verifier_source}" "AWG package verifier"
    "${DEVOUR_AMNEZIAWG_WINDOWS_X64_TUNNEL_SHA256}"
    "${DEVOUR_AMNEZIAWG_WINDOWS_X64_TUNNEL_BYTES}"
    "go${DEVOUR_AMNEZIAWG_WINDOWS_GO_VERSION}"
    "${DEVOUR_AMNEZIAWG_WINDOWS_GO_EXECUTABLE_SHA256}"
    "${DEVOUR_AMNEZIAWG_WINDOWS_GO_MOD_SHA256}"
    "${DEVOUR_AMNEZIAWG_WINDOWS_GO_SUM_SHA256}")
message(STATUS "PASS Windows AWG security overlay and deployment pins")

expect_pin(DEVOUR_HYSTERIA_WINDOWS_AMD64_BYTES "23809536")
expect_pin(DEVOUR_HYSTERIA_WINDOWS_AMD64_SHA256 "628481e52efc862a748272966d42744bd6c14acf64c286f5009d197451914bb2")
expect_pin(DEVOUR_HYSTERIA_WINDOWS_CRYPTO_VERSION "v0.56.0")
expect_pin(DEVOUR_HYSTERIA_WINDOWS_TEXT_VERSION "v0.41.0")
expect_material("packaging/hysteria-v2.12.1-security/${DEVOUR_HYSTERIA_WINDOWS_DEPENDENCY_PATCH}"
    DEVOUR_HYSTERIA_WINDOWS_DEPENDENCY_PATCH_BYTES DEVOUR_HYSTERIA_WINDOWS_DEPENDENCY_PATCH_SHA256)
source_section("set(DEVOUR_WINDOWS_HYSTERIA_CONFIGURED 0)"
    "set(\n    DEVOUR_LINUX_HYSTERIA_EXECUTABLE" windows_hysteria)
source_section("set(DEVOUR_LINUX_HYSTERIA_CONFIGURED 0)"
    "set(\n    DEVOUR_WINDOWS_XRAY_EXECUTABLE" linux_hysteria)
require_text("${windows_hysteria}" "Windows Hysteria validation" RHY20004
    DEVOUR_HYSTERIA_WINDOWS_DEPENDENCY_PATCH_SHA256
    DEVOUR_HYSTERIA_WINDOWS_SOURCE_TREE_DIGEST
    DEVOUR_HYSTERIA_WINDOWS_CRYPTO_VERSION DEVOUR_HYSTERIA_WINDOWS_TEXT_VERSION)
if(windows_hysteria MATCHES "DEVOUR_HYSTERIA_SOURCE_ARCHIVE" OR
   windows_hysteria MATCHES "goImage")
    message(FATAL_ERROR "RHY20004 must not depend on a source archive or Docker image")
endif()
require_text("${linux_hysteria}" "Linux Hysteria validation" RHY2L002
    DEVOUR_HYSTERIA_DEPENDENCY_PATCH_SHA256)
if(windows_hysteria MATCHES "DEVOUR_HYSTERIA_DEPENDENCY_PATCH" OR
   linux_hysteria MATCHES "DEVOUR_HYSTERIA_WINDOWS_DEPENDENCY_PATCH")
    message(FATAL_ERROR "Hysteria Windows/Linux overlays are conflated")
endif()
foreach(source provision_source verifier_source)
    require_text("${${source}}" "Hysteria ${source}" RHY20004
        "${DEVOUR_HYSTERIA_WINDOWS_AMD64_SHA256}"
        "${DEVOUR_HYSTERIA_WINDOWS_DEPENDENCY_PATCH}"
        "${DEVOUR_HYSTERIA_WINDOWS_DEPENDENCY_PATCH_SHA256}"
        dependencyCryptoVersion dependencyTextVersion)
endforeach()
message(STATUS "PASS Windows Hysteria overlay isolated from Linux")

expect_pin(DEVOUR_XRAY_WINDOWS_X64_EXECUTABLE_BYTES "36254720")
expect_pin(DEVOUR_XRAY_WINDOWS_X64_EXECUTABLE_SHA256 "008037dbec99cac9423f59a40eba14e69db1b3b9807de97d24703e865eda4a35")
set(xray_release_mod_sha "89aba11359b0f82abb0683f8c0b30cf236faac7c7cbaff76fb588b12e6d92da7")
set(xray_release_sum_sha "13861e1a5eacdd72e01572e36d167150575342d68b1d564039e6a6b2ff0d1cb6")
expect_material("packaging/xray-v26.3.27-security/windows/go.mod"
    2073 xray_release_mod_sha)
expect_material("packaging/xray-v26.3.27-security/windows/go.sum"
    15338 xray_release_sum_sha)
source_section("set(DEVOUR_WINDOWS_XRAY_CONFIGURED 0)"
    "set(\n    DEVOUR_LINUX_XRAY_EXECUTABLE" windows_xray)
source_section("set(DEVOUR_LINUX_XRAY_CONFIGURED 0)"
    "set(\n    DEVOUR_WINDOWS_OPENVPN_INSTALLER" linux_xray)
require_text("${windows_xray}" "Windows Xray validation" RXRY0004
    DEVOUR_XRAY_WINDOWS_OVERLAY_GO_MOD_SHA256 DEVOUR_XRAY_WINDOWS_OVERLAY_GO_SUM_SHA256
    DEVOUR_XRAY_WINDOWS_SOURCE_TREE_DIGEST)
if(windows_xray MATCHES "Xray-windows-64" OR
   windows_xray MATCHES "DEVOUR_XRAY_SOURCE_ARCHIVE" OR
   windows_xray MATCHES "goImage")
    message(FATAL_ERROR "RXRY0004 must not ship the upstream release archive or depend on Docker")
endif()
require_text("${linux_xray}" "Linux Xray validation"
    DEVOUR_XRAY_OVERLAY_GO_MOD_SHA256 DEVOUR_XRAY_OVERLAY_GO_SUM_SHA256)
if(windows_xray MATCHES "DEVOUR_XRAY_OVERLAY_GO_" OR
   linux_xray MATCHES "DEVOUR_XRAY_WINDOWS_OVERLAY_GO_")
    message(FATAL_ERROR "Xray Windows/Linux overlays are conflated")
endif()
foreach(source provision_source verifier_source)
    require_text("${${source}}" "Xray ${source}"
        "${DEVOUR_XRAY_WINDOWS_X64_EXECUTABLE_SHA256}"
        "${DEVOUR_XRAY_WINDOWS_X64_EXECUTABLE_BYTES}"
        "${DEVOUR_XRAY_WINDOWS_OVERLAY_GO_MOD_SHA256}"
        "${DEVOUR_XRAY_WINDOWS_OVERLAY_GO_SUM_SHA256}")
endforeach()
message(STATUS "PASS Windows Xray overlay isolated from Linux")

file(READ "${DEVOUR_SOURCE_DIR}/packaging/amneziawg-windows-v3-security/security.mod" awg_modules)
file(READ "${DEVOUR_SOURCE_DIR}/packaging/xray-v26.3.27-security/windows/go.mod" xray_modules)
file(READ "${DEVOUR_SOURCE_DIR}/packaging/client-api-udp-windows-security/go.mod" udp_modules)
foreach(modules awg_modules xray_modules udp_modules)
    require_text("${${modules}}" "Windows dependency graph ${modules}"
        "golang.org/x/crypto v0.60.0" "golang.org/x/net v0.64.0")
endforeach()
require_text("${xray_modules}" "Windows Xray dependency graph" "google.golang.org/grpc v1.83.2")
message(STATUS "PASS Windows-only security dependency floors")

foreach(contract IN ITEMS RAWG0007 RHY20005 RXRY0005)
    set(receipt_sha256 "${DEVOUR_WINDOWS_ENGINE_RELEASE_${contract}_RECEIPT_SHA256}")
    string(LENGTH "${receipt_sha256}" receipt_digest_length)
    if(NOT receipt_digest_length EQUAL 64 OR NOT receipt_sha256 MATCHES "^[a-f0-9]+$")
        message(FATAL_ERROR "Reviewed Windows receipt SHA-256 is missing: ${contract}")
    endif()
    foreach(source IN ITEMS provision_source verifier_source)
        require_text("${${source}}" "${contract} ${source}"
            "'${contract}' { '${receipt_sha256}' }")
    endforeach()
endforeach()

# Independent CMake implementation of the source tree digest defined in
# scripts/build-windows-engines-from-source.ps1: SHA-256 over
# "<relpath>\t<bytes>\t<sha256>\n" for every file in ordinal path order.
function(expect_source_tree relative_root digest_pin files_pin)
    set(root "${DEVOUR_SOURCE_DIR}/${relative_root}")
    if(NOT IS_DIRECTORY "${root}")
        message(FATAL_ERROR "Vendored Windows engine source is missing: ${relative_root}")
    endif()
    file(GLOB_RECURSE entries LIST_DIRECTORIES false RELATIVE "${root}" "${root}/*")
    list(SORT entries COMPARE STRING CASE SENSITIVE ORDER ASCENDING)
    set(manifest_text "")
    set(count 0)
    foreach(entry IN LISTS entries)
        if(IS_SYMLINK "${root}/${entry}")
            message(FATAL_ERROR "Vendored source contains a symlink: ${relative_root}/${entry}")
        endif()
        if(entry MATCHES "(^|/)([.]env[^/]*|secrets)(/|$)|[.](key|pem|pfx)$")
            message(FATAL_ERROR "Source digest refuses secret-like file without reading it: ${entry}")
        endif()
        file(SIZE "${root}/${entry}" entry_bytes)
        file(SHA256 "${root}/${entry}" entry_sha)
        string(APPEND manifest_text "${entry}\t${entry_bytes}\t${entry_sha}\n")
        math(EXPR count "${count} + 1")
    endforeach()
    string(SHA256 actual_digest "${manifest_text}")
    if(NOT count EQUAL ${files_pin} OR
       NOT actual_digest STREQUAL "${${digest_pin}}")
        message(FATAL_ERROR
            "${relative_root} is ${count} files/${actual_digest}, expected ${${files_pin}} files/${${digest_pin}}")
    endif()
endfunction()

file(READ "${DEVOUR_SOURCE_DIR}/scripts/build-windows-engines-from-source.ps1"
    source_builder)
file(READ "${DEVOUR_SOURCE_DIR}/scripts/prepare-windows-engine-security-deps.py"
    source_preparer)
expect_source_tree("${DEVOUR_AMNEZIAWG_WINDOWS_SOURCE_DIRECTORY}"
    DEVOUR_AMNEZIAWG_WINDOWS_SOURCE_TREE_DIGEST DEVOUR_AMNEZIAWG_WINDOWS_SOURCE_TREE_FILES)
expect_source_tree("${DEVOUR_XRAY_WINDOWS_SOURCE_DIRECTORY}"
    DEVOUR_XRAY_WINDOWS_CHECKOUT_TREE_DIGEST DEVOUR_XRAY_WINDOWS_CHECKOUT_TREE_FILES)
# Hysteria's Windows tree is assembled independently. The build hashes its
# staged inputs with name-only markers for the excluded upstream fixtures.
set(hysteria_windows_overlay_sha "71307931748f2316060e29e18be8d539978cb1e4f367df8c5530a75735013e6e")
set(hysteria_windows_overlay "packaging/hysteria-v2.12.1-security/windows-go-1.26.12-dependencies.json")
expect_material("${hysteria_windows_overlay}"
    6353 hysteria_windows_overlay_sha)
expect_material("${DEVOUR_XRAY_WINDOWS_STAGING_RECORD}"
    DEVOUR_XRAY_WINDOWS_STAGING_RECORD_BYTES DEVOUR_XRAY_WINDOWS_STAGING_RECORD_SHA256)
file(READ "${DEVOUR_SOURCE_DIR}/${DEVOUR_XRAY_WINDOWS_STAGING_RECORD}" xray_staging)
string(JSON xray_base_files GET "${xray_staging}" baseTree 0)
string(JSON xray_base_sha GET "${xray_staging}" baseTree 1)
string(JSON xray_stage_files GET "${xray_staging}" stageTree 0)
string(JSON xray_stage_sha GET "${xray_staging}" stageTree 1)
if(NOT xray_base_files EQUAL DEVOUR_XRAY_WINDOWS_CHECKOUT_TREE_FILES OR
   NOT xray_base_sha STREQUAL DEVOUR_XRAY_WINDOWS_CHECKOUT_TREE_DIGEST OR
   NOT xray_stage_files EQUAL 3914 OR
   NOT xray_stage_sha STREQUAL "b863a3d1e388198edd46a122bbd8941cd1ac91b9f365102a9bdbc1c8f389ac14")
    message(FATAL_ERROR "RXRY0005 staging record must bind the reviewed base and prepared trees")
endif()
require_text("${source_preparer}" "Windows source preparer"
    "${hysteria_windows_overlay}" "${DEVOUR_XRAY_WINDOWS_STAGING_RECORD}"
    "baseTree=XRAY_STAGING['baseTree']" "stageTree=XRAY_STAGING['stageTree']")
require_text("${source_builder}" "Windows source builder"
    RAWG0007 RHY20005 RXRY0005
    third_party/amneziawg-windows third_party/hysteria third_party/xray-core
    "SourceTreeDigest = '60bfd2329528106009faf721959673eb7764137400e7ea133e66c5eb4a879ab8'"
    "SourceTreeDigest = 'd9365d585425fd726a77dd6f78158991c97dda1e9448f4d4273dc477bed48dff'"
    "SourceTreeFiles = 1024" "SourceTreeFiles = 3405"
    "OverlayRecordSha256 = '${hysteria_windows_overlay_sha}'"
    "StagingRecord = '${DEVOUR_XRAY_WINDOWS_STAGING_RECORD}'"
    "StagingRecordSha256 = '${DEVOUR_XRAY_WINDOWS_STAGING_RECORD_SHA256}'"
    "SourceTreeFiles = $staging.stageTree[0]" "SourceTreeDigest = $staging.stageTree[1]"
    "Sha256 = 'db82ea21d952a65c8e2355e9291037a59ca2a0207d939f61d234fecf5c2308c5'"
    "Sha256 = '40208d5e48ccdae891f8c36703f4503696a91907f25601d8ce3e4e3506273495'"
    "Sha256 = '0523e3ea3b074d1a1fc6ee1707d7643251fd1506b1fc5bc2f7f497c327a2d8fc'"
    "Bytes = 5312512" "Bytes = 23368192" "Bytes = 36527104"
    "${DEVOUR_WINDOWS_ENGINE_RELEASE_GO_EXECUTABLE_SHA256}"
    "${DEVOUR_AMNEZIAWG_WINDOWS_X64_WINTUN_SHA256}"
    "${DEVOUR_AMNEZIAWG_WINDOWS_WINTUN_LICENSE_SHA256}"
    "GOPROXY = 'off'" "GOTOOLCHAIN = 'local'" "-mod=vendor"
    "'tool', 'nm'" "golang.org/x/crypto/openpgp" "refusing candidate"
    VENDORED_SOURCE_TREE_AND_TOOLCHAIN_DIGEST_PINNED_REPRODUCIBLE_BUILD)
# Superseded artifact names may appear only in the -LegacyNames lists that
# replace an old flat bundle; they are never downloaded or shipped.
string(REGEX REPLACE "-LegacyNames @[(][^)]*[)]" "" source_builder_without_legacy "${source_builder}")
if(source_builder_without_legacy MATCHES "docker|Invoke-WebRequest|tar[.]exe|Xray-windows-64[.]zip|[.]tar[.]gz")
    message(FATAL_ERROR "Windows source builder must not use Docker, downloads, or archives")
endif()
# The vendored module files are exactly the reviewed overlays.
expect_material("third_party/amneziawg-windows/go.mod"
    DEVOUR_AMNEZIAWG_WINDOWS_GO_MOD_BYTES DEVOUR_AMNEZIAWG_WINDOWS_GO_MOD_SHA256)
expect_material("third_party/amneziawg-windows/go.sum"
    DEVOUR_AMNEZIAWG_WINDOWS_GO_SUM_BYTES DEVOUR_AMNEZIAWG_WINDOWS_GO_SUM_SHA256)
expect_material("third_party/xray-core/go.mod"
    DEVOUR_XRAY_WINDOWS_OVERLAY_GO_MOD_BYTES DEVOUR_XRAY_WINDOWS_OVERLAY_GO_MOD_SHA256)
expect_material("third_party/xray-core/go.sum"
    DEVOUR_XRAY_WINDOWS_OVERLAY_GO_SUM_BYTES DEVOUR_XRAY_WINDOWS_OVERLAY_GO_SUM_SHA256)
expect_material("third_party/hysteria/LICENSE.md"
    DEVOUR_HYSTERIA_LICENSE_BYTES DEVOUR_HYSTERIA_LICENSE_SHA256)
expect_material("third_party/xray-core/LICENSE"
    DEVOUR_XRAY_LICENSE_BYTES DEVOUR_XRAY_LICENSE_SHA256)
# The reviewed Hysteria overlay leaves go.work.sum at the exact upstream bytes.
set(hysteria_go_work_sum_bytes 42736)
set(hysteria_go_work_sum_sha256
    "e3caf68a97eaf6477b31b8d90dbe7ecf64e9b742c08aadb0ff3062f762198f44")
expect_material("third_party/hysteria/go.work.sum"
    hysteria_go_work_sum_bytes hysteria_go_work_sum_sha256)
require_text("${source_builder}" "Windows source builder go.work.sum pin"
    "'go.work.sum' = @(42736, '${hysteria_go_work_sum_sha256}')")
# Superseded Windows builders must refuse and point at the vendored builder.
foreach(legacy_builder IN ITEMS
        build-hysteria-engine.ps1 build-xray-engine.ps1
        build-windows-amneziawg-tunnel.ps1)
    file(READ "${DEVOUR_SOURCE_DIR}/scripts/${legacy_builder}" legacy_source)
    require_text("${legacy_source}" "Superseded Windows builder ${legacy_builder}"
        "throw 'Windows "
        "scripts/build-windows-engines-from-source.ps1 -Engine ")
endforeach()
# The toolchain is authenticated as a whole: the pinned Go archive is
# hash-checked and freshly extracted, the llvm-mingw tree digest is verified,
# and no unchecked pre-extracted GOROOT can be supplied.
require_text("${source_builder}" "Windows source builder toolchain"
    "${DEVOUR_WINDOWS_ENGINE_RELEASE_GO_ARCHIVE}"
    "$goArchiveBytes = ${DEVOUR_WINDOWS_ENGINE_RELEASE_GO_ARCHIVE_BYTES}"
    "${DEVOUR_WINDOWS_ENGINE_RELEASE_GO_ARCHIVE_SHA256}"
    "Assert-ExactFile -Path $GoArchive -Bytes $goArchiveBytes"
    "[IO.Compression.ZipFile]::OpenRead($GoArchive)"
    "[IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $destination)"
    "$actualGoExecutableSha256 -cne $goExecutableSha256"
    "${DEVOUR_AMNEZIAWG_WINDOWS_LLVM_MINGW_TREE_DIGEST}"
    "$llvmMingwTreeFiles = ${DEVOUR_AMNEZIAWG_WINDOWS_LLVM_MINGW_TREE_FILES}"
    "Get-SourceTreeDigest -Root $llvmRootPath")
string(FIND "${source_builder}" "$GoRoot" unchecked_go_root)
if(NOT unchecked_go_root EQUAL -1)
    message(FATAL_ERROR "Windows source builder must not accept an unchecked GOROOT")
endif()
if(EXISTS "${DEVOUR_SOURCE_DIR}/out/toolchains/${DEVOUR_WINDOWS_ENGINE_RELEASE_GO_ARCHIVE}")
    file(SIZE "${DEVOUR_SOURCE_DIR}/out/toolchains/${DEVOUR_WINDOWS_ENGINE_RELEASE_GO_ARCHIVE}" go_archive_bytes)
    file(SHA256 "${DEVOUR_SOURCE_DIR}/out/toolchains/${DEVOUR_WINDOWS_ENGINE_RELEASE_GO_ARCHIVE}" go_archive_sha)
    if(NOT go_archive_bytes EQUAL DEVOUR_WINDOWS_ENGINE_RELEASE_GO_ARCHIVE_BYTES OR
       NOT go_archive_sha STREQUAL DEVOUR_WINDOWS_ENGINE_RELEASE_GO_ARCHIVE_SHA256)
        message(FATAL_ERROR "Local Go archive does not match the pinned release")
    endif()
endif()

# Inherited toolchain/network/codegen variables are pinned or removed.
require_text("${source_builder}" "Windows source builder environment"
    "GOCACHEPROG = $null" "GO111MODULE = 'on'" "GOFIPS140 = 'off'"
    "GOAMD64 = 'v1'" "GOEXPERIMENT = $null" "GODEBUG = $null"
    "GOENV = 'off'" "GOFLAGS = '-p=1'" "GOMAXPROCS = '1'" "CGO_CPPFLAGS = $null"
    "GOTMPDIR = $null"
    "TEMP = (Join-Path $repositoryRoot 'out\\diag\\tmp')"
    "TMP = (Join-Path $repositoryRoot 'out\\diag\\tmp')"
    "TMPDIR = (Join-Path $repositoryRoot 'out\\diag\\tmp')"
    "CGO_CXXFLAGS = $null" "CGO_FFLAGS = $null" "CXX = $null" "AR = $null"
    "PKG_CONFIG = $null" "GOROOT_FINAL = $null"
    # The llvm-mingw clang driver honors these (CPATH, C_INCLUDE_PATH and
    # CCC_OVERRIDE_OPTIONS were proven to reach it); none may leak into cgo.
    "CPATH = $null" "C_INCLUDE_PATH = $null" "CPLUS_INCLUDE_PATH = $null"
    "OBJC_INCLUDE_PATH = $null" "LIBRARY_PATH = $null" "COMPILER_PATH = $null"
    "GCC_EXEC_PREFIX = $null" "SDKROOT = $null" "CCC_OVERRIDE_OPTIONS = $null"
    "INCLUDE = $null" "LIB = $null" "CL = $null" "SOURCE_DATE_EPOCH = $null"
    "DEPENDENCIES_OUTPUT = $null"
    "[switch] $FlatOutput" "-FlatOutput requires a single -Engine")

# Go telemetry can POST to telemetry.go.dev from a caller profile in mode
# "on" (GOPROXY=off does not stop it): every go invocation uses this run's
# private telemetry directory, created with mode "off" before the first one.
require_text("${source_builder}" "Windows source builder telemetry"
    "TEST_TELEMETRY_DIR = $goTelemetryDirectory" "GOTELEMETRY = 'off'"
    "GO_TELEMETRY_CHILD = $null" "GO_TELEMETRY_CHILD_UPLOAD = $null"
    "throw 'The private Go telemetry directory must exist before any go invocation.'"
    "throw 'The private Go telemetry mode changed during the build.'")
string(FIND "${source_builder}" "[IO.File]::WriteAllText($goTelemetryModeFile, 'off'" telemetry_mode_write)
string(FIND "${source_builder}" "$versionOutput = Invoke-PinnedGo" first_go_invocation)
string(FIND "${source_builder}" "$goTelemetryDirectory = Join-Path $toolchainRoot 'telemetry'" telemetry_directory)
if(telemetry_directory LESS 0 OR telemetry_mode_write LESS telemetry_directory OR
   NOT first_go_invocation GREATER telemetry_mode_write)
    message(FATAL_ERROR "The private Go telemetry mode must be 'off' before the first go invocation")
endif()

# Upgrade ordering in the provisioner: read-only preflight of every package
# input, legacy files, the agent-first process-exit stop barrier, then the
# backed-up replacement transaction that is undone on any failure.
string(REPLACE "\r\n" "\n" provision_lf "${provision_source}")
string(REPLACE "\r" "" provision_lf "${provision_lf}")
if(WIN32)
    # Guards preserve original action order. Check that order on an AST-proved
    # projection; the independent sweep rejects any unguarded fallible block.
    if(DEFINED DEVOUR_BINARY_DIR AND NOT DEVOUR_BINARY_DIR STREQUAL "")
        set(guard_projection_root "${DEVOUR_BINARY_DIR}")
    else()
        set(guard_projection_root "${CMAKE_CURRENT_BINARY_DIR}")
    endif()
    set(guard_projection_directory "${guard_projection_root}/primary-guard-proof")
    file(MAKE_DIRECTORY "${guard_projection_directory}")
    set(guard_projection "${guard_projection_directory}/primary-guard-business-source.ps1")
    execute_process(COMMAND powershell.exe -NoProfile -File
        "${DEVOUR_SOURCE_DIR}/tests/helpers/ProjectPrimaryGuardBusinessSource.ps1"
        -SourceDirectory "${DEVOUR_SOURCE_DIR}" -OutputPath "${guard_projection}"
        RESULT_VARIABLE projection_result ERROR_VARIABLE projection_error)
    if(NOT projection_result EQUAL 0)
        message(FATAL_ERROR "Primary guard projection refused: ${projection_error}")
    endif()
    file(READ "${guard_projection}" projection_source)
    string(REPLACE "\r\n" "\n" provision_lf "${projection_source}")
    string(REPLACE "\r" "" provision_lf "${provision_lf}")
endif()
function(expect_order source label)
    set(previous_position -1)
    foreach(step IN LISTS ARGN)
        string(FIND "${source}" "${step}" step_position)
        if(step_position LESS 0 OR NOT step_position GREATER previous_position)
            message(FATAL_ERROR "${label} order broken at: ${step}")
        endif()
        set(previous_position ${step_position})
    endforeach()
endfunction()
function(provision_function name output)
    string(FIND "${provision_lf}" "\nfunction ${name} {\n" start)
    if(start LESS 0)
        message(FATAL_ERROR "Provisioner lost function ${name}")
    endif()
    string(SUBSTRING "${provision_lf}" ${start} -1 tail)
    string(SUBSTRING "${tail}" 1 -1 tail)
    if(name STREQUAL "Invoke-DevourProvisioningCoordinator")
        # Last production function: a bounded footer, not the first inner brace.
        string(FIND "${tail}" "\n}\nInvoke-DevourProvisioningCoordinator -Operation $PSCmdlet.ParameterSetName" end)
        if(NOT end LESS 0)
            math(EXPR end "${end} + 3")
        endif()
    else()
        # Guard projection can put an inner closing brace in column zero.
        # Production functions are bounded by the next top-level declaration.
        string(FIND "${tail}" "\nfunction " end)
    endif()
    if(end LESS 0)
        message(FATAL_ERROR "Unbounded production function ${name}")
    endif()
    string(SUBSTRING "${tail}" 0 ${end} body)
    set(${output} "${body}" PARENT_SCOPE)
endfunction()
provision_function(Invoke-DevourProvisioningCoordinator coordinator_body)
expect_order("${coordinator_body}" "Provisioner upgrade"
    "\n$wireGuardPlan = Test-WireGuardDllCandidate"
    "\n    $optional=Invoke-DevourOptionalEngineAction -Component AmneziaWG -Stage Candidate -Action {\n        Test-AmneziaWireGuardBundle"
    "\n    if($optional.Succeeded){$amneziaPlan=$optional.Value}"
    "\n    $optional=Invoke-DevourOptionalEngineAction -Component Hysteria2 -Stage Candidate -Action {\n        Test-Hysteria2Bundle"
    "\n    if($optional.Succeeded){$hysteria2Plan=$optional.Value}"
    "\n    $optional=Invoke-DevourOptionalEngineAction -Component VLESS -Stage Candidate -Action {\n        Test-XrayRealityBundle"
    "\n    if($optional.Succeeded){$xrayPlan=$optional.Value}"
    "\n    $candidateResult=Invoke-DevourOptionalOpenVpnAction -Stage 'Candidate' -Action {"
    "\n$clientHash = (Get-FileHash"
    "\n$sourceAgentHandle=Assert-DevourPrivilegedExecutable -Path $agentSource -ExpectedSha256 $agentHash"
    "\n$sourceClientHandle=Assert-DevourPrivilegedExecutable"
    "\nforeach($dll in $runtimeFiles){\n    Retain-DevourPrivilegedInput $dll.FullName"
    "\nInvoke-DevourCutoverStage 'RB_CUTOVER_PREFLIGHT' {"
    "\n    $verified=Invoke-DevourPreparedOptionalOpenVpnSelfCheck"
    "Remove-LegacyEngineBundles -Root $InstallRoot"
    "\n$script:LiveTransaction = $null\n$previousServices = if($DeferTransactionCommit){$Script:MsiTransaction.PreviousServices}else{Get-DevourServiceState}\n"
    "\nif($DeferTransactionCommit){$null=Start-LiveTransaction -Root $InstallRoot}"
    "\ntry {\n    if($EnableOpenVpn){$Script:SharedOpenVpnCutoverEntered=$true}\n    # The stop phase is under recovery control"
    "\n    if(-not $Script:NamespacePlan.LegacyPending){\n        if($Script:PreparedPackageUpgrade){Assert-DevourPreparedPackageUpgradeReady}\n        if($previousServices.AgentExisted){Invoke-DevourCaptureReplacementSession}\n        Stop-DevourServicesAndWait -Root $InstallRoot\n        $null = Start-LiveTransaction -Root $InstallRoot\n        Backup-DevourProtectionSnapshot\n        if($Script:PreparedPackageUpgrade){\n            Invoke-DevourPreparedPackageUpgradeCleanup -Executable $agentSource -ExpectedSha256 $agentHash\n        }elseif ($previousServices.AgentExisted) {\n            Invoke-InstalledStandbyCleanup -Root $InstallRoot\n        }\n    }elseif($EnableOpenVpn){"
    "\n        $postStop=Invoke-DevourOptionalOpenVpnAction -Stage 'PostStopRuntime' -Action {Invoke-DevourOpenVpnPostStopStage -Plan $openVpnPlan}"
    "\n    $library = Install-WireGuardDll"
    "\n        $optional=Invoke-DevourOptionalEngineAction -Component AmneziaWG -Stage Publication -Action {\n            Install-AmneziaWireGuardTunnel"
    "\n        if($optional.Succeeded){$amneziaLibrary=$optional.Value}"
    "\n        $optional=Invoke-DevourOptionalEngineAction -Component Hysteria2 -Stage Publication -Action {\n            Install-Hysteria2Engine"
    "\n        if($optional.Succeeded){$hysteria2Engine=$optional.Value}"
    "\n        $optional=Invoke-DevourOptionalEngineAction -Component VLESS -Stage Publication -Action {\n            Install-XrayRealityEngine"
    "\n        if($optional.Succeeded){$xrayEngine=$optional.Value}"
    "\n    Copy-FileIfDifferent -Source $agentSource -Destination $agentTarget"
    "\n    Install-DevourRecoveryBridge $InstallRoot $agentSource $agentHash $runtimeFiles $PSCommandPath\n"
    "\n        Backup-LiveFile -Path (Get-DevourPreparedPath)"
    "\n        $receipt=New-DevourPreparedReceipt $values $clientUsersPolicy $agentTarget $agentHash $ClientExecutable"
    "\n        Write-DevourPreparedReceipt $receipt"
    "\n        $prepared=Read-DevourPreparedReceipt\n        Complete-DevourPreparedRelocation $prepared"
    "\n    }else{\n        Publish-DevourPreparedTuple $values $clientUsersPolicy $agentTarget $agentHash\n    }\n"
    "\n    # Commit point:"
    "\n}\ncatch {"
    "\n    Undo-LiveTransaction -PreviousServices $previousServices -Failure $_"
    "\nfinally {\n    Remove-TemporaryWireGuardCandidate -Plan $wireGuardPlan\n}\n"
    "\nComplete-LiveTransaction\n"
    "\nWrite-DevourOptionalEngineResults -AttemptId $InstallAttemptId\n"
    "\nWrite-DevourOptionalOpenVpnResult -AttemptId $InstallAttemptId\n"
    "\nif (-not $EnableOpenVpn -and -not $Script:OpenVpnUnavailableReason -and (Test-Path $RegistryPath)) {\n    Remove-DisabledOpenVpnAdapters\n}\n"
    "\nWrite-Host \"  -DDEVOUR_WINDOWS_AGENT_EXPECTED_SHA256=$agentHash\"")
# Publication moved into a typed shared function. Keep every former inline
# registry/history/executable-hold/start assertion on its actual body, and
# bind both normal and relocation calls above after staging/bridge creation.
# The real relocation function owns its stop barrier after NEW preflight.
# The execution/fault fixtures below exercise these functions on retained state;
# keep this supplemental source-order assertion precise for the current flow.
provision_function(Complete-DevourPreparedRelocation complete_body)
expect_order("${complete_body}" "Prepared preflight before cutover"
    "Invoke-DevourPreparedOptionalOpenVpnSelfCheck $Prepared -DocumentPath $checkPath"
    "$previousPreparedServices=Get-DevourServiceState"
    "$null=Start-LiveTransaction -Root $InstallRoot"
    "Backup-LiveFile -Path (Get-DevourPreparedPath)"
    "Invoke-DevourCutoverStage 'RB_CUTOVER_RECEIPT' {Write-DevourPreparedReceipt $Prepared.Document}"
    "Invoke-DevourCutoverStage 'RB_CUTOVER_STOP'"
    "Backup-DevourProtectionSnapshot"
    "Invoke-DevourCutoverStage 'RB_CUTOVER_AGENT_COPY'"
    "Invoke-DevourCutoverStage 'RB_CUTOVER_OWNED_CLEANUP'"
    "Invoke-DevourCutoverStage 'RB_CUTOVER_HELPER_REMOVE'"
    "Publish-DevourPreparedTuple"
    "$Prepared.Document.phase='StartFailed'"
    "$Prepared.Document.phase='Completed'")
provision_function(Publish-DevourPreparedTuple publish_body)
expect_order("${publish_body}" "Protected tuple publication"
    "Backup-DevourProtectionSnapshot"
    "Set-DevourPublicAgentImageAccess $agentTarget $agentHash $clientUsersPolicy.AllowedSids"
    "Set-Acl -LiteralPath $RegistryPath -AclObject $usersRegistryAcl"
    "foreach ($name in $values.Keys) {"
    "-Value $clientUsersPolicy.PolicyText -Force"
    "Set-RestrictedRegistryAcl -Path $RegistryPath"
    "\n    $executableHandle = Assert-DevourPrivilegedExecutable -Path $agentTarget -ExpectedSha256 $agentHash\n"
    "Invoke-DevourCutoverStage 'RB_CUTOVER_HISTORY' {Invoke-DevourPreparedHistory -AgentTarget $agentTarget}"
    "finally { $executableHandle.Dispose() }"
    "Invoke-DevourCutoverStage 'RB_CUTOVER_SCM' {"
    "Set-DevourOwnedServiceRegistration -AgentTarget $agentTarget"
    "Set-Service -Name $ServiceName -StartupType Automatic -ErrorAction Stop"
    "Start-DevourPreparedAgent"
    "Assert-DevourPublishedAgentAdmission")
# Diagnostic freezing is intentionally lifted from the privilege-order projection.
# Check start-stage initialization on the unprojected production function.
set(projected_provision "${provision_lf}")
file(READ "${DEVOUR_SOURCE_DIR}/scripts/provision-agent.ps1" unprojected_provision)
string(REPLACE "\r\n" "\n" provision_lf "${unprojected_provision}")
string(REPLACE "\r" "" provision_lf "${provision_lf}")
provision_function(Start-DevourPreparedAgent start_body)
set(provision_lf "${projected_provision}")
expect_order("${start_body}" "Production agent start and immutable primary"
    "Start-DevourServiceAndWait -Name $ServiceName"
    "if($service.Status -ne 'Running'){throw 'Agent did not reach Running'}"
    "RB_AGENT_START_FAILED"
    "Get-DevourServiceBootstrapReason")
provision_function(Start-DevourServiceAndWait bounded_start_body)
expect_order("${bounded_start_body}" "Bounded native service start"
    "Get-Service -Name $Name -ErrorAction Stop"
    "if([string]$service.Status -ceq 'StartPending'){Wait-DevourServiceStartSettled $service}"
    "$service.Start()"
    "$service.WaitForStatus([ServiceProcess.ServiceControllerStatus]::Running,[TimeSpan]::FromSeconds(105))"
    "\n    $service.Refresh()"
    "Agent did not reach Running within its service start deadline")
provision_function(Invoke-DevourProvisioningCoordinator coordinator_body)
require_text("${coordinator_body}" "Actual production forward branch"
    "if($Script:SharedOpenVpnCutoverEntered"
    "if($Script:NamespacePlan.LegacyPending)"
    "Undo-LiveTransaction -PreviousServices $previousServices -Failure $_")
# Destructive OpenVPN adapter removal never happens inside the undo scope.
string(FIND "${provision_lf}" "\ntry {\n    if($EnableOpenVpn){$Script:SharedOpenVpnCutoverEntered=$true}\n    # The stop phase is under recovery control" transaction_start)
string(FIND "${provision_lf}" "\n}\ncatch {\n    # Always throws" transaction_end)
math(EXPR transaction_length "${transaction_end} - ${transaction_start}")
string(SUBSTRING "${provision_lf}" ${transaction_start} ${transaction_length} transaction_body)
if(transaction_body MATCHES "Remove-OpenVpnAdapters|Remove-DisabledOpenVpnAdapters")
    message(FATAL_ERROR "OpenVPN adapters must be removed only after the commit point")
endif()
# Post-commit steps warn and never throw, even under a Stop warning preference.
foreach(post_commit IN ITEMS Complete-LiveTransaction Remove-DisabledOpenVpnAdapters
        Remove-TemporaryWireGuardCandidate)
    provision_function(${post_commit} post_commit_body)
    if(post_commit_body MATCHES "throw|Undo-LiveTransaction" OR
       NOT post_commit_body MATCHES "catch {\n        Write-Warning [^\n]*-WarningAction Continue\n")
        message(FATAL_ERROR "${post_commit} must be warning-only")
    endif()
endforeach()
# Recovery restarts only the main agent, never the demand-started AWG helper.
provision_function(Restore-AgentServices restore_services_body)
if(restore_services_body MATCHES "Start-(Service|DevourServiceAndWait) -Name [$]AmneziaWireGuard(Reserve)?ServiceName")
    message(FATAL_ERROR "Recovery must never start the AWG helper directly")
endif()
# Recovery re-registers Disabled, always re-applies the recovery policy, and
# re-enables the previous start type only right before the intentional start.
expect_order("${restore_services_body}" "Agent service recovery"
    "if ($PreviousServices.AgentExisted) {"
    "Set-DevourOwnedServiceRegistration -AgentTarget"
    "Set-AgentServiceRecovery -Name $ServiceName"
    "$baselineReady=-not$KeepStopped -and (Assert-DevourRestoredBaselineReady -PreviousServices $PreviousServices)"
    "$canRestart=($PreviousServices.AgentWasRunning -or $recoverDisabled) -and $baselineReady"
    "$restoreStartType=if(-not$baselineReady){'Disabled'}elseif($recoverDisabled){'Automatic'}elseif($canRestart -and $PreviousServices.AgentStartType -ceq 'Disabled'){'Manual'}else{$PreviousServices.AgentStartType}"
    "Set-Service -Name $ServiceName -StartupType $restoreStartType"
    "if ($canRestart) {"
    "Start-DevourServiceAndWait -Name $ServiceName")
provision_function(Set-DevourOwnedServiceRegistration owned_registration_body)
expect_order("${owned_registration_body}" "Owned service registration remains Disabled"
    "$action=if(Get-Service -Name $ServiceName -ErrorAction SilentlyContinue){'config'}else{'create'}"
    "Invoke-DevourScCommand $action $ServiceName 'binPath='"
    "'start=' 'disabled' 'obj=' 'LocalSystem' 'depend=' 'BFE/Nsi/Tcpip'"
    "if($LASTEXITCODE -ne 0)"
    "Set-AgentServiceRecovery -Name $ServiceName")
string(FIND "${restore_services_body}" "if (-not $existing) {" registration_branch)
string(FIND "${restore_services_body}" "Set-AgentServiceRecovery" recovery_call)
string(FIND "${restore_services_body}" "\n        }\n        # Always:" registration_branch_end)
if(registration_branch_end LESS 0 OR NOT recovery_call GREATER registration_branch_end)
    message(FATAL_ERROR "The recovery policy must be re-applied whenever the agent existed, not only when re-registered")
endif()
# A queued SCM recovery restart can only be refused by a Disabled start type:
# every stop barrier disables the agent before stopping it, and an incomplete
# rollback reports that it was left Disabled and how to re-enable it.
provision_function(Disable-AgentServiceStart disable_function)
if(NOT disable_function MATCHES "Set-Service -Name [$]ServiceName -StartupType Disabled -ErrorAction Stop")
    message(FATAL_ERROR "Disable-AgentServiceStart must set the agent Disabled")
endif()
provision_function(Undo-LiveTransaction undo_function_disabled)
string(FIND "${undo_function_disabled}" "Backup kept at '$($transaction.BackupDirectory)'.$(Get-AgentDisabledNote" disabled_note)
if(disabled_note LESS 0)
    message(FATAL_ERROR "Incomplete rollback must report a Disabled agent")
endif()
string(FIND "${provision_lf}" "\n    Complete-LiveTransaction" complete_inside_transaction)
if(NOT complete_inside_transaction EQUAL -1)
    message(FATAL_ERROR "Backup cleanup must run after the commit, outside the undo scope")
endif()
provision_function(Complete-LiveTransaction complete_function)
if(complete_function MATCHES "throw|Undo-LiveTransaction" OR
   NOT complete_function MATCHES "catch {\n        Write-Warning")
    message(FATAL_ERROR "Backup cleanup must be non-fatal and never undo")
endif()
provision_function(Stop-DevourServicesAndWait stop_sequence)
# Prove fixed SCM ownership and retain process identities read-only before
# disabling recovery. The ordered fixed list stops the agent before helpers;
# the previous service state still belongs to the transaction's caller.
if(stop_sequence MATCHES "Get-DevourServiceState|return ")
    message(FATAL_ERROR "Stop barrier must not capture transaction state or return before proving process exit")
endif()
expect_order("${stop_sequence}" "Service stop barrier"
    "Assert-DevourOwnedServiceRegistration -Root $Root"
    "$serviceNames=@($ServiceName,$AmneziaWireGuardServiceName,$AmneziaWireGuardReserveServiceName)"
    "$initial=@(Get-InstallRootProcesses -Root $Root -ServiceNames $serviceNames)"
    "$Script:LiveRuntimeMutationEntered=$true"
    "Disable-AgentServiceStart"
    "foreach($name in $serviceNames){"
    "Stop-DevourServiceAndWait -Name $name"
    "$owned=@(Get-ServiceProcesses -Root $Root -ServiceNames @($name))"
    "Wait-InstallRootProcessesExit -Processes $owned -TimeoutSeconds 30"
    "$service.WaitForStatus([ServiceProcess.ServiceControllerStatus]::Stopped,[TimeSpan]::FromSeconds(5))"
    "if($name -ceq $ServiceName){"
    "$second=@(Get-InstallRootProcesses -Root $Root -ServiceNames $serviceNames)"
    "Wait-InstallRootProcessesExit -Processes ($initial+$second) -TimeoutSeconds 30"
    "$remaining=@(Get-InstallRootProcesses -Root $Root -ServiceNames $serviceNames)"
    "if(@($remaining|Where-Object {-not$_.HasExited}).Count){throw (New-DevourInstallException -Code 'RB_CUTOVER_STOP'")
provision_function(Assert-DevourOwnedServiceRegistration stop_ownership_body)
require_text("${stop_ownership_body}" "Stop barrier exact service ownership proof"
    "@(@($ServiceName,''),@($AmneziaWireGuardServiceName,' --amneziawg-tunnel-helper'),@($AmneziaWireGuardReserveServiceName,' --amneziawg-tunnel-reserve-helper'))"
    "$value.ImagePath -ine ($image+$pair[1]) -or $value.ObjectName -cne 'LocalSystem'"
    "Foreign or conflicting service registration; no service was controlled")
provision_function(Stop-DevourServiceAndWait bounded_stop_body)
require_text("${bounded_stop_body}" "Bounded native service stop"
    "$service.Stop();$service.WaitForStatus([ServiceProcess.ServiceControllerStatus]::Stopped,[TimeSpan]::FromSeconds(30))")
provision_function(Copy-FileIfDifferent copy_function)
expect_order("${copy_function}" "Live file write" "Backup-LiveFile -Path $fullDestination" "Copy-DevourProtectedFile")
provision_function(Undo-LiveTransaction undo_function)
# Without a transaction nothing was replaced: restart what was stopped, with
# no second stop attempt. With one: stop, restore files, registry, services.
expect_order("${undo_function}" "Rollback"
    "$transaction.Phase='RollbackPending';Save-DevourMsiTransaction $transaction"
    "Invoke-DevourFailedInstallSafetyCleanup -Failure $Failure"
    "if (-not $transaction) {"
    "Restore-AgentServices -PreviousServices $PreviousServices"
    "Stop-DevourServicesAndWait -Root $InstallRoot"
    "Invoke-InstalledStandbyCleanup -Root $InstallRoot"
    "Copy-DevourProtectedFile $record.Backup"
    "Restore-RegistrySnapshot -Snapshot"
    "Restore-DevourProtectionSnapshot $transaction"
    "if ($problems.Count -ne 0) {"
    "Backup kept at"
    "Remove-Item -LiteralPath $transaction.BackupDirectory")
string(FIND "${undo_function}" "Restore-AgentServices" last_restart REVERSE)
string(FIND "${undo_function}" "Restore-RegistrySnapshot -Snapshot" registry_restore)
if(NOT last_restart GREATER registry_restore)
    message(FATAL_ERROR "Rollback must restart previous services after restoring files and registry")
endif()
provision_function(Start-LiveTransaction start_function)
expect_order("${start_function}" "Transaction start"
    "if($DeferTransactionCommit){"
    "Start-DevourMsiTransaction"
    "$script:LiveTransaction=$Script:MsiTransaction"
    "return $script:LiveTransaction"
    "$registry = Get-RegistrySnapshot" "$script:LiveTransaction = [pscustomobject]@{")
# Preflight functions never write: no copy, directory, ACL or registry change.
foreach(preflight IN ITEMS Test-WireGuardDllCandidate Test-AmneziaWireGuardBundle
        Test-Hysteria2Bundle Test-XrayRealityBundle Test-OpenVpnBundle)
    provision_function(${preflight} preflight_body)
    if(preflight_body MATCHES "Copy-FileIfDifferent|Copy-Item|New-Item|Set-RestrictedAcl|Set-Acl|ItemProperty|msiexec|Remove-Item -LiteralPath [$]target")
        message(FATAL_ERROR "Preflight ${preflight} writes installation state")
    endif()
endforeach()
string(FIND "${provision_lf}" "\nInvoke-Uninstall" unused)
provision_function(Invoke-Uninstall uninstall_function)
string(FIND "${uninstall_function}" "if(Test-Path -LiteralPath $InstallRoot){Assert-DevourProtectedNamespace -Root $InstallRoot}" normal_uninstall_start)
if(normal_uninstall_start LESS 0)
    message(FATAL_ERROR "Normal uninstall lost namespace proof")
endif()
string(SUBSTRING "${uninstall_function}" 0 ${normal_uninstall_start} legacy_uninstall)
string(SUBSTRING "${uninstall_function}" ${normal_uninstall_start} -1 normal_uninstall)
expect_order("${legacy_uninstall}" "Independent legacy uninstall"
    "Stop-DevourServicesAndWait -Root $Script:NamespacePlan.LegacyRoot"
    "Invoke-OwnedWfpCleanup -LegacyNamespace -IncludeNrpt"
    "if($reserveCleanupRequired){throw"
    "Invoke-DevourCommittedUninstallCleanup -Services $legacyServices -DeletionFiles @() -Legacy")
if(legacy_uninstall MATCHES "Invoke-InstalledStandbyCleanup|Get-ItemProperty|Copy-Item|Set-Acl")
    message(FATAL_ERROR "Legacy uninstall imported old filesystem authority")
endif()
expect_order("${normal_uninstall}" "Normal protected uninstall"
    "Stop-DevourServicesAndWait -Root $InstallRoot" "Invoke-DevourUninstallProtectionCleanup"
    "Invoke-InstalledStandbyCleanup -Root $InstallRoot -ForUninstall"
    "\n        Invoke-OwnedWfpCleanup -IncludeNrpt -RecoverableProbe"
    "\n    } { Invoke-OwnedWfpCleanup -LegacyNamespace -IncludeNrpt -RecoverableProbe } -RetainPendingCleanup:$reserveCleanupRequired"
    "Remove-OpenVpnAdapters"
    "Wait-DevourPendingNativeCommands"
    "Invoke-DevourCommittedUninstallCleanup -Services @($awgService,$awgReserveService,$agentService) -DeletionFiles $deletionFiles -DeletionRefused:$deletionRefused")
require_text("${normal_uninstall}" "Reserve cleanup retains retry authority"
    "-RetainPendingCleanup:$reserveCleanupRequired")
provision_function(Invoke-DevourCommittedUninstallCleanup committed_uninstall)
expect_order("${committed_uninstall}" "Committed uninstall proves absence before retiring the maintenance image"
    "Write-DevourPrivateBytes $path"
    "foreach($stoppedService in $Services)"
    "Invoke-DevourScCommand delete $name"
    "Get-DevourUninstallServiceRegistration $name"
    "if($status -eq 1060){break}"
    "$debt.services_remaining=$remaining.ToArray()"
    "Remove-Item -LiteralPath $RegistryPath"
    "$remaining.Count -eq 0"
    "if($complete)"
    "Remove-DevourCanonicalUninstallFile $deferredAgentFile")
provision_function(Remove-DevourStoppedLegacyHelper remove_helpers_body)
require_text("${remove_helpers_body}" "Both fixed AWG helpers repaired before publication"
    "@(@($AmneziaWireGuardServiceName,' --amneziawg-tunnel-helper'),@($AmneziaWireGuardReserveServiceName,' --amneziawg-tunnel-reserve-helper'))"
    "Get-Service -Name $pair[0]"
    "if([string]$service.Status -ne 'Stopped')"
    "$value.ObjectName -cne 'LocalSystem'"
    "$value.ImagePath -inotin @(($newImage+$pair[1]),($oldImage+$pair[1]))"
    "Invoke-DevourScCommand config $pair[0] 'binPath=' ($newImage+$pair[1]) 'start=' 'demand' 'obj=' 'LocalSystem'")
expect_order("${remove_helpers_body}" "Owned stopped helper proof before in-place repair"
    "Get-Service -Name $pair[0]"
    "if([string]$service.Status -ne 'Stopped')"
    "Foreign AWG service registration; repair refused"
    "Invoke-DevourScCommand config $pair[0]")
if(remove_helpers_body MATCHES "(sc[.]exe|Invoke-DevourScCommand) delete|Start-Service|Start-DevourServiceAndWait")
    message(FATAL_ERROR "Owned stopped helper repair must never delete or start a service")
endif()
if(provision_lf MATCHES "Remove-LegacyEngineFiles -EngineRoot [$]engineRoot `\n        -Names [$]Legacy")
    message(FATAL_ERROR "Legacy engine files must not be removed after live engine bytes are replaced")
endif()
message(STATUS "PASS Windows engines pinned to vendored third_party source trees")
message(STATUS "Windows engine security pins: 6/6 groups PASS")

provision_function(Complete-DevourPreparedRelocation resume_body)
expect_order("${resume_body}" "Prepared exact forward recovery"
    "Stop-DevourServicesAndWait -Root $InstallRoot"
    "Invoke-OwnedWfpCleanup -LegacyNamespace"
    "Remove-DevourStoppedLegacyHelper"
    "Publish-DevourPreparedTuple"
    "$Prepared.Document.phase='Completed'")
# Earlier writes prepare the candidate or retain StartFailed. Require the
# final flush in the Completed tail, rather than the function's first write.
string(FIND "${resume_body}" "$Prepared.Document.phase='Completed'" completed_position)
string(SUBSTRING "${resume_body}" ${completed_position} -1 completed_tail)
require_text("${completed_tail}" "Completed receipt flush"
    "Invoke-DevourCutoverStage 'RB_CUTOVER_RECEIPT' {Write-DevourPreparedReceipt $Prepared.Document}")
provision_function(Invoke-DevourPreparedHistory history_body)
expect_order("${history_body}" "Protected history boundary"
    "Invoke-DevourBoundedCommand $AgentTarget @('--provision-update-install-history') 30"
    "$script:LASTEXITCODE=$result.ExitCode"
    "if($LASTEXITCODE -ne 0)")
