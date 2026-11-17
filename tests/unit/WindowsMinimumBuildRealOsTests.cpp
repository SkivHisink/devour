#include "../../packaging/windows/WindowsMinimumBuild.h"
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <cwchar>

int wmain(int argc, wchar_t** argv) {
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    HMODULE guard{};
    try {
        if (argc != 2 && argc != 3) throw std::runtime_error("Expected the actual built or shipped Guard DLL path");
        using LegacyQuery=LONG (WINAPI*)(OSVERSIONINFOW*);
        const auto legacyQuery=reinterpret_cast<LegacyQuery>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"),"RtlGetVersion"));
        OSVERSIONINFOW legacy{};legacy.dwOSVersionInfoSize=sizeof(legacy);
        if (!legacyQuery || legacyQuery(&legacy)<0) throw std::runtime_error("Legacy version observation failed");
        if (argc==3 && (std::wcscmp(argv[2],L"--require-version-shim") || legacy.dwMajorVersion>=10U))
            throw std::runtime_error("Compatibility-layer regression did not actually reproduce the legacy version lie");
        DWORD registryMajor{}, bytes=sizeof(registryMajor);
        if (RegGetValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
                L"CurrentMajorVersionNumber", RRF_RT_REG_DWORD | RRF_SUBKEY_WOW6464KEY, nullptr,
                &registryMajor, &bytes) != ERROR_SUCCESS) throw std::runtime_error("Real OS major read failed");
        wchar_t registryBuild[32]{}; bytes=sizeof(registryBuild);
        if (RegGetValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
                L"CurrentBuildNumber", RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY, nullptr,
                registryBuild, &bytes) != ERROR_SUCCESS) throw std::runtime_error("Real OS build read failed");
        wchar_t* end{}; const auto expectedBuild=std::wcstoul(registryBuild,&end,10);
        if (!*registryBuild || *end || !devour::installer::windowsBuildSupported(registryMajor,expectedBuild))
            throw std::runtime_error("Real-OS test requires a supported Win10 2004+ or Win11 build machine");
        const auto current=devour::installer::currentWindowsBuild();
        if (!devour::installer::windowsBuildSupported(current) || current.major!=registryMajor || current.build!=expectedBuild)
            throw std::runtime_error("Common currentWindowsBuild falsely refused or misreported the real OS");
        const auto path=std::filesystem::absolute(argv[1]);
        guard=LoadLibraryExW(path.c_str(),nullptr,LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS);
        if (!guard) throw std::runtime_error("Actual Guard DLL load failed");
        using Check=UINT (WINAPI*)(DWORD*,DWORD*,DWORD*);
        const auto check=reinterpret_cast<Check>(GetProcAddress(guard,"DevourCheckWindowsVersion"));
        if (!check) throw std::runtime_error("Actual Guard read-only version export absent");
        DWORD major{},build{},error{};
        if (check(&major,&build,&error)!=ERROR_SUCCESS || error || major!=registryMajor || build!=expectedBuild)
            throw std::runtime_error("Actual Guard version path falsely refused this supported OS");
        if (check(nullptr,&build,&error)!=ERROR_INVALID_PARAMETER)
            throw std::runtime_error("Read-only Guard ABI admitted invalid output pointers");
        FreeLibrary(guard);guard=nullptr;
        std::cout<<"PASS REAL_OS common and actual Guard: major="<<major<<" build="<<build
            <<" win32="<<error<<"; legacy_major="<<legacy.dwMajorVersion<<" legacy_build="<<legacy.dwBuildNumber
            <<"; independent 64-bit OS registry agrees; no install or UI\n";
        return 0;
    } catch (const std::exception& ex) {
        if (guard) FreeLibrary(guard);
        std::cerr<<"FAIL REAL_OS: "<<ex.what()<<"; Win32="<<GetLastError()<<'\n';
        return 1;
    }
}
