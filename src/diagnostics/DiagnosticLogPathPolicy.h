#pragma once

#include <cstddef>
#include <filesystem>
#include <string>

namespace devour::diagnostics::path_policy {

// Syntax only: no filesystem access or directory creation. NativeSink proves
// fixed/local storage, ancestors, owner, ACL and file identity separately.
[[nodiscard]] inline bool safeDirectorySyntax(const std::filesystem::path& path)
{
    if (path.empty() || !path.is_absolute() || path.filename().empty() ||
        path == path.root_path() || path.native().size() > 240U) return false;
#ifdef _WIN32
    const auto& native = path.native();
    if (native.size() < 4U || native[1] != L':' ||
        !((native[0] >= L'A' && native[0] <= L'Z') || (native[0] >= L'a' && native[0] <= L'z'))) return false;
#else
    if (!path.root_name().empty() || path.native().starts_with("//")) return false;
#endif
    std::size_t count = 0U;
    for (const auto& component : path.relative_path()) {
        // Windows paths stay UTF-16. Converting to string() here uses a narrow
        // code page and can throw for an otherwise valid Unicode profile name.
        const auto& value = component.native();
#ifdef _WIN32
        if (value.empty() || value == L"." || value == L".." || value.size() > 128U) return false;
        for (const wchar_t character : value) {
            if (character < L' ' || character == L'\x7f' || character == L':' || character == L'\\') return false;
        }
        if (value.back() == L'.' || value.back() == L' ') return false;
        if (value.find_first_of(L"<>\"|?*") != std::wstring::npos) return false;
        std::wstring upper;
        for (const wchar_t character : value) upper += character >= L'a' && character <= L'z'
            ? static_cast<wchar_t>(character - L'a' + L'A') : character;
        upper = upper.substr(0U, upper.find(L'.'));
        if (upper == L"CON" || upper == L"PRN" || upper == L"AUX" || upper == L"NUL" ||
            (upper.size() == 4U && (upper.starts_with(L"COM") || upper.starts_with(L"LPT")) &&
                upper[3] >= L'0' && upper[3] <= L'9')) return false;
#else
        if (value.empty() || value == "." || value == ".." || value.size() > 128U) return false;
        for (const unsigned char character : value) {
            if (character < 32U || character == 127U || character == ':' || character == '\\') return false;
        }
#endif
        ++count;
    }
    return count >= 2U;
}

} // namespace devour::diagnostics::path_policy
