#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "WindowsInteractiveLaunchFixture.h"

#include <string>
#include <vector>

int wmain(int argc, wchar_t** argv)
{
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    if (argc != 4) return ERROR_INVALID_PARAMETER;
    const bool tree = std::wstring(argv[1]) == L"--tree";
    if (!tree && std::wstring(argv[1]) != L"--leaf") return ERROR_INVALID_PARAMETER;
    const auto readyName = tree ? std::wstring(argv[2]) + L".tree-ready" : std::wstring(argv[2]);
    const auto ready = OpenEventW(EVENT_MODIFY_STATE, FALSE, readyName.c_str());
    const auto stop = OpenEventW(SYNCHRONIZE, FALSE, argv[3]);
    if (!ready || !stop) return static_cast<int>(GetLastError());
    HANDLE mapping = nullptr, helperJob = nullptr;
    InteractiveLaunchFixture* shared = nullptr;
    PROCESS_INFORMATION helper{};
    DWORD error = ERROR_SUCCESS;
    if (tree) {
        mapping = OpenFileMappingW(FILE_MAP_WRITE, FALSE, argv[2]);
        if (mapping) shared = static_cast<InteractiveLaunchFixture*>(MapViewOfFile(mapping, FILE_MAP_WRITE, 0U, 0U, sizeof(*shared)));
        if (!shared) error = GetLastError();
        if (!error) {
            shared->desktopProcess = GetCurrentProcessId();
            wchar_t value[8]{};
            SetLastError(ERROR_SUCCESS);
            shared->cleanEnvironment = GetEnvironmentVariableW(interactiveLaunchPoison, value, 8U) == 0U &&
                GetLastError() == ERROR_ENVVAR_NOT_FOUND;
            std::vector<wchar_t> image(32768U);
            const auto length = GetModuleFileNameW(nullptr, image.data(), static_cast<DWORD>(image.size()));
            if (!length || length >= image.size()) error = ERROR_BAD_PATHNAME;
            const auto commandText = L"\"" + std::wstring(image.data(), length) + L"\" --leaf \"" +
                std::wstring(argv[2]) + L".helper-ready\" \"" + argv[3] + L"\"";
            std::vector<wchar_t> command(commandText.begin(), commandText.end());
            command.push_back(L'\0');
            STARTUPINFOW startup{sizeof(startup)};
            if (!error && !CreateProcessW(image.data(), command.data(), nullptr, nullptr, FALSE,
                    CREATE_NO_WINDOW | CREATE_SUSPENDED, nullptr, nullptr, &startup, &helper)) error = GetLastError();
            if (!error) {
                helperJob = CreateJobObjectW(nullptr, nullptr);
                JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
                limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
                limits.BasicLimitInformation.ActiveProcessLimit = 1U;
                if (!helperJob || !SetInformationJobObject(helperJob, JobObjectExtendedLimitInformation, &limits, sizeof(limits)) ||
                    !AssignProcessToJobObject(helperJob, helper.hProcess)) error = GetLastError();
                else {
                    shared->helperJobAssigned = 1;
                    shared->helperProcess = helper.dwProcessId;
                    if (ResumeThread(helper.hThread) == static_cast<DWORD>(-1)) error = GetLastError();
                }
            }
            shared->error = error;
        }
    }
    SetEvent(ready);
    if (!error && WaitForSingleObject(stop, 15000U) != WAIT_OBJECT_0) error = ERROR_TIMEOUT;
    if (helper.hProcess) {
        if (WaitForSingleObject(helper.hProcess, 5000U) != WAIT_OBJECT_0) TerminateProcess(helper.hProcess, ERROR_PROCESS_ABORTED);
        CloseHandle(helper.hThread);
        CloseHandle(helper.hProcess);
    }
    if (helperJob) CloseHandle(helperJob);
    if (shared) UnmapViewOfFile(shared);
    if (mapping) CloseHandle(mapping);
    CloseHandle(stop);
    CloseHandle(ready);
    return static_cast<int>(error);
}
