include_guard(GLOBAL)

# Claude's live DiagnosticLog.cpp is protected from merge edits. Keep that
# current implementation as the single source for every platform, and derive
# only Android's private-directory opening at configure time. The exact
# replacement anchors make future source drift fail closed for review.
function(devour_android_diagnostic_log_source source output_variable)
    if(NOT ANDROID)
        message(FATAL_ERROR "Android diagnostic source is only valid for an Android target")
    endif()
    if(NOT EXISTS "${source}")
        message(FATAL_ERROR "Protected diagnostic source does not exist: ${source}")
    endif()
    file(READ "${source}" _devour_diagnostic_source)
    string(REPLACE "\r\n" "\n" _devour_diagnostic_source "${_devour_diagnostic_source}")

    set(_devour_include_before [=[#include "profile/PosixStoragePolicy.h"
]=])
    set(_devour_include_after [=[#include "profile/PosixStoragePolicy.h"
#include "profile/StorageSupport.h"
]=])
    set(_devour_open_before [=[        Descriptor current(::open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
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
    set(_devour_open_after [=[        // Android cannot traverse /data. StorageSupport walks from the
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

    foreach(_devour_anchor IN ITEMS include open)
        set(_devour_before "${_devour_${_devour_anchor}_before}")
        set(_devour_after "${_devour_${_devour_anchor}_after}")
        string(FIND "${_devour_diagnostic_source}" "${_devour_before}" _devour_first)
        if(_devour_first EQUAL -1)
            message(FATAL_ERROR "Android diagnostic ${_devour_anchor} anchor changed; review the protected live source before adapting")
        endif()
        string(LENGTH "${_devour_before}" _devour_anchor_length)
        math(EXPR _devour_tail_begin "${_devour_first} + ${_devour_anchor_length}")
        string(SUBSTRING "${_devour_diagnostic_source}" ${_devour_tail_begin} -1 _devour_tail)
        string(FIND "${_devour_tail}" "${_devour_before}" _devour_duplicate)
        if(NOT _devour_duplicate EQUAL -1)
            message(FATAL_ERROR "Android diagnostic ${_devour_anchor} anchor is not unique")
        endif()
        string(REPLACE "${_devour_before}" "${_devour_after}"
            _devour_diagnostic_source "${_devour_diagnostic_source}")
    endforeach()

    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
        "${source}" "${CMAKE_CURRENT_FUNCTION_LIST_FILE}")
    set(_devour_output "${CMAKE_CURRENT_BINARY_DIR}/generated/android/DiagnosticLog.cpp")
    get_filename_component(_devour_output_directory "${_devour_output}" DIRECTORY)
    file(MAKE_DIRECTORY "${_devour_output_directory}")
    set(_devour_previous "")
    if(EXISTS "${_devour_output}")
        file(READ "${_devour_output}" _devour_previous)
    endif()
    if(NOT _devour_previous STREQUAL _devour_diagnostic_source)
        file(WRITE "${_devour_output}" "${_devour_diagnostic_source}")
    endif()
    set(${output_variable} "${_devour_output}" PARENT_SCOPE)
endfunction()
