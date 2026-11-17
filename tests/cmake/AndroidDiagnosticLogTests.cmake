cmake_minimum_required(VERSION 3.25)
if(NOT IS_DIRECTORY "${DEVOUR_SOURCE_DIR}" OR NOT DEFINED DEVOUR_TEST_BINARY_DIR)
    message(FATAL_ERROR "DEVOUR_SOURCE_DIR and DEVOUR_TEST_BINARY_DIR are required")
endif()
get_filename_component(test_root "${DEVOUR_TEST_BINARY_DIR}" ABSOLUTE)
get_filename_component(source_root "${DEVOUR_SOURCE_DIR}" ABSOLUTE)
if(test_root STREQUAL source_root)
    message(FATAL_ERROR "Diagnostic fixtures must use a separate test binary directory")
endif()
set(source "${DEVOUR_SOURCE_DIR}/src/diagnostics/DiagnosticLog.cpp")
file(SHA256 "${source}" before_hash)
file(READ "${source}" original)
string(REPLACE "\r\n" "\n" original "${original}")
set(fixture "${test_root}/android-diagnostic-log")
file(MAKE_DIRECTORY "${fixture}")
file(WRITE "${fixture}/CMakeLists.txt" "cmake_minimum_required(VERSION 3.25)\nproject(AndroidDiagnosticContract NONE)\ninclude(\"${DEVOUR_SOURCE_DIR}/cmake/AndroidDiagnosticLog.cmake\")\ndevour_android_diagnostic_log_source(\"\${ADAPTER_SOURCE}\" diagnostic_source)\n")

string(REPLACE "Descriptor current(::open(\"/\", O_RDONLY | O_DIRECTORY | O_CLOEXEC));"
    "Descriptor current(::open(\"/changed-anchor\", O_RDONLY | O_DIRECTORY | O_CLOEXEC));"
    mutated "${original}")
if(mutated STREQUAL original)
    message(FATAL_ERROR "Mutation fixture did not alter the protected source copy")
endif()
file(WRITE "${fixture}/mutated.cpp" "${mutated}")
file(WRITE "${fixture}/duplicate.cpp" "${original}\n#include \"profile/PosixStoragePolicy.h\"\n")

foreach(case IN ITEMS real drift duplicate non-android)
    set(case_source "${source}")
    set(case_android TRUE)
    if(case STREQUAL drift)
        set(case_source "${fixture}/mutated.cpp")
    elseif(case STREQUAL duplicate)
        set(case_source "${fixture}/duplicate.cpp")
    elseif(case STREQUAL non-android)
        set(case_android FALSE)
    endif()
    execute_process(COMMAND "${CMAKE_COMMAND}" -S "${fixture}" -B "${fixture}/${case}"
        "-DADAPTER_SOURCE=${case_source}" "-DANDROID=${case_android}"
        RESULT_VARIABLE result OUTPUT_VARIABLE output ERROR_VARIABLE error)
    if(case STREQUAL real)
        if(NOT result EQUAL 0)
            message(FATAL_ERROR "Live Android diagnostic source rejected: ${output}${error}")
        endif()
    elseif(result EQUAL 0 OR NOT "${error}" MATCHES "Android diagnostic")
        message(FATAL_ERROR "Diagnostic gate did not reject ${case}: ${output}${error}")
    endif()
    message(STATUS "PASS: ${case}")
endforeach()

file(READ "${fixture}/real/generated/android/DiagnosticLog.cpp" generated)
file(READ "${DEVOUR_SOURCE_DIR}/src/diagnostics/DiagnosticLog.h" diagnostic_header)
# FieldNames is now positional: the enum lives in the header, not the .cpp.
# Verify its cardinality and the TLS ordinal rather than requiring the old
# switch implementation's Field::TlsFailureFlags spelling in the derivative.
function(devour_diagnostic_field_error header implementation output)
    string(REGEX MATCH "enum class Field : std::uint8_t [{]([^}]+)[}]" field_enum "${header}")
    set(field_body "${CMAKE_MATCH_1}")
    string(REGEX REPLACE "//[^\n]*" "" field_body "${field_body}")
    string(REGEX MATCHALL "[A-Za-z_][A-Za-z_0-9]*" fields "${field_body}")
    string(REGEX MATCH "std::array<std::string_view, ([0-9]+)> FieldNames[{]([^}]+)[}]"
        field_table "${implementation}")
    set(declared_count "${CMAKE_MATCH_1}")
    set(table_body "${CMAKE_MATCH_2}")
    string(REGEX MATCHALL "\"[^\"]+\"" names "${table_body}")
    list(LENGTH fields field_count)
    list(LENGTH names name_count)
    list(FIND fields TlsFailureFlags tls_index)
    set(error "")
    if(NOT field_enum OR NOT field_table OR tls_index LESS 0)
        set(error "missing TLS field or positional field schema")
    elseif(NOT field_count EQUAL name_count OR NOT name_count EQUAL declared_count)
        set(error "positional field schema cardinality differs")
    else()
        list(GET names ${tls_index} tls_name)
        if(NOT tls_name STREQUAL "\"tls_failure_flags\"")
            set(error "TLS diagnostic field ordinal differs")
        endif()
    endif()
    set(${output} "${error}" PARENT_SCOPE)
endfunction()
devour_diagnostic_field_error("${diagnostic_header}" "${generated}" field_error)
if(field_error)
    message(FATAL_ERROR "Android derivative lost the current Claude TLS diagnostic field: ${field_error}")
endif()
foreach(case IN ITEMS missing-enum missing-name swapped-ordinal missing-entry)
    set(case_header "${diagnostic_header}")
    set(case_source "${generated}")
    if(case STREQUAL missing-enum)
        string(REPLACE "TlsFailureFlags," "RemovedTlsFailureFlags," case_header "${case_header}")
    elseif(case STREQUAL missing-name)
        string(REPLACE "\"tls_failure_flags\"" "\"removed_tls_failure_flags\"" case_source "${case_source}")
    elseif(case STREQUAL swapped-ordinal)
        string(REPLACE "\"tls_failure_flags\",\n    \"stage_profile_failure\""
            "\"stage_profile_failure\",\n    \"tls_failure_flags\"" case_source "${case_source}")
    else()
        string(REPLACE "\"stage_profile_failure\"," "" case_source "${case_source}")
    endif()
    if(case_header STREQUAL diagnostic_header AND case_source STREQUAL generated)
        message(FATAL_ERROR "Diagnostic field negative control did not mutate ${case}")
    endif()
    devour_diagnostic_field_error("${case_header}" "${case_source}" field_error)
    if(NOT field_error)
        message(FATAL_ERROR "Diagnostic field gate accepted ${case}")
    endif()
    message(STATUS "PASS: rejected ${case}")
endforeach()
# Reverse the complete approved include and directory opening substitutions.
# Equality then proves every other current Claude implementation byte survives
# (apart from normalized CRLF line endings in the generated build source).
string(REPLACE "#include \"profile/PosixStoragePolicy.h\"\n#include \"profile/StorageSupport.h\"\n"
    "#include \"profile/PosixStoragePolicy.h\"\n" restored "${generated}")
set(android_open [=[        // Android cannot traverse /data. StorageSupport walks from the
        // configured Context filesDir anchor and validates private descendants.
        if (profile::storage::ensurePrivateDirectory(options.directory) !=
                profile::storage::PrivateDirectoryError::None) return false;
        Descriptor current(::open(options.directory.c_str(),
            O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
        struct stat directoryInfo{};
        if (!current.valid() || fstat(current.get(), &directoryInfo) != 0 ||
            !policy::isExactAndroidPrivateDirectory(metadata(directoryInfo),
                static_cast<std::uint64_t>(geteuid()))) return false;
]=])
set(original_open [=[        Descriptor current(::open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
        if (!current.valid()) return false;
        std::size_t index = 0U, count = 0U;
        for (const auto& component : options.directory.relative_path()) { (void)component; ++count; }
        for (const auto& component : options.directory.relative_path()) {
            ++index;
            const auto name = component.native();
            const bool leaf = index == count;
            if (leaf && !localFilesystem(current.get())) return false;
            if (leaf && mkdirat(current.get(), name.c_str(), 0700) != 0 && errno != EEXIST) return false;
            Descriptor next(openat(current.get(), name.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
            struct stat info{};
            if (!next.valid() || fstat(next.get(), &info) != 0 || (leaf
                    ? !policy::isPrivateDirectory(metadata(info), static_cast<std::uint64_t>(geteuid()))
                    : !policy::isSafeAncestorDirectory(metadata(info)))) return false;
            current = std::move(next);
        }
]=])
string(REPLACE "${android_open}" "${original_open}" restored "${restored}")
if(NOT restored STREQUAL original)
    message(FATAL_ERROR "Android derivative changed code outside the approved storage adaptation")
endif()
file(SHA256 "${source}" after_hash)
if(NOT before_hash STREQUAL after_hash)
    message(FATAL_ERROR "Protected DiagnosticLog.cpp was modified")
endif()
message(STATUS "PASS: only approved storage adaptation, current Claude field preserved, source hash unchanged")
