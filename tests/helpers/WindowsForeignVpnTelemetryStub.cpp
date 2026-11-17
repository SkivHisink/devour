#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <array>
#include <cwchar>
#include <iostream>
#include <string>
#include <string_view>

namespace {
struct ChildProof {
    HANDLE child{};
    DWORD processId{};
    LONG ready{};
};
bool publishChildProof(const std::wstring_view adapter) {
    const auto first = adapter.find(L'-'), last = adapter.find(L'-', first + 1U);
    if (first == adapter.npos || last == adapter.npos) return false;
    const std::wstring parentText(adapter.substr(first + 1U, last - first - 1U));
    wchar_t* end{};
    const auto parentId = std::wcstoul(parentText.c_str(), &end, 10);
    if (!parentId || !end || *end) return false;
    const auto name = L"Local\\DevourForeignVpnTelemetry-" + std::wstring(adapter);
    const auto mapping = OpenFileMappingW(FILE_MAP_WRITE, FALSE, name.c_str());
    if (!mapping) return false;
    auto* proof = static_cast<ChildProof*>(MapViewOfFile(mapping, FILE_MAP_WRITE, 0U, 0U, sizeof(ChildProof)));
    if (!proof) { CloseHandle(mapping); return false; }
    const auto parent = OpenProcess(PROCESS_DUP_HANDLE, FALSE, parentId);
    HANDLE observed{};
    const bool duplicated = parent && DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(),
        parent, &observed, SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE, FALSE, 0U);
    if (parent) CloseHandle(parent);
    if (duplicated) {
        proof->child = observed;
        proof->processId = GetCurrentProcessId();
        InterlockedExchange(&proof->ready, 1L);
    }
    UnmapViewOfFile(proof);
    CloseHandle(mapping);
    return duplicated;
}
}

int wmain(int argc, wchar_t** argv) {
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    if (argc != 4 || std::wstring_view(argv[1]) != L"show") return 2;
    const std::wstring_view adapter(argv[2]);
    if (adapter == L"timeout") { Sleep(INFINITE); return 0; }
    if (adapter.starts_with(L"timeout-") || adapter.starts_with(L"overflow-")) {
        if (!publishChildProof(adapter)) return 5;
        if (adapter.starts_with(L"overflow-")) {
            const std::array<char, 4096U> output{};
            for (unsigned i = 0U; i < 32U; ++i) {
                DWORD written{};
                if (!WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), output.data(),
                        static_cast<DWORD>(output.size()), &written, nullptr) || written != output.size()) {
                    Sleep(INFINITE);
                    return 6;
                }
            }
        }
        // A finite natural exit would hide a leaked telemetry process.
        Sleep(INFINITE);
        return 0;
    }
    if (std::wstring_view(argv[2]) != L"fixture") return 3;
    const std::string publicKey(43, 'A');
    if (std::wstring_view(argv[3]) == L"endpoints") std::cout << publicKey << "=\t203.0.113.17:51820\n";
    else if (std::wstring_view(argv[3]) == L"latest-handshakes") std::cout << publicKey << "=\t1999\n";
    else return 4;
    return 0;
}
