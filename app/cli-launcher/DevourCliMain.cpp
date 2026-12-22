// devour-cli: runs the installed Devour application's command mode and shows
// its output in this terminal. The application binary sits next to this one;
// it is never looked up through PATH.
//
// Windows: Devour.exe is a GUI-subsystem program, so started from a console it
// would print nowhere. This console program starts it with its standard
// streams on pipes and forwards them (UTF-8, Unicode console aware).
// Linux: Devour writes directly to the terminal. The launcher execs one-shot
// commands and uses a private stdin pipe for held connections or access keys.

#include "DevourCliArguments.h"

#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <shellapi.h>
#include <objbase.h>
#include <sddl.h>
#include <atomic>
#include <thread>
#else
#include "LinuxHeldConnectionStop.h"
#include "client/linux/InvokingUser.h"
#include <algorithm>
#include <cerrno>
#include <csignal>
#include <climits>
#include <fcntl.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>
#endif

#ifndef DEVOUR_CLI_VERSION
#define DEVOUR_CLI_VERSION "0.0.0"
#endif

namespace {

using devour::cli_launcher::CliPlan;

std::string trimmed(std::string value)
{
    const auto first = value.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) {
        return {};
    }
    const auto last = value.find_last_not_of(" \t\r\n");
    return value.substr(first, last - first + 1U);
}

#ifdef _WIN32

std::wstring widen(const std::string& text)
{
    if (text.empty()) return {};
    const int size = MultiByteToWideChar(CP_UTF8, 0, text.data(), int(text.size()), nullptr, 0);
    std::wstring wide(std::size_t(size > 0 ? size : 0), L'\0');
    if (size > 0) MultiByteToWideChar(CP_UTF8, 0, text.data(), int(text.size()), wide.data(), size);
    return wide;
}

std::string narrow(const std::wstring& text)
{
    if (text.empty()) return {};
    const int size = WideCharToMultiByte(CP_UTF8, 0, text.data(), int(text.size()), nullptr, 0, nullptr, nullptr);
    std::string bytes(std::size_t(size > 0 ? size : 0), '\0');
    if (size > 0) WideCharToMultiByte(CP_UTF8, 0, text.data(), int(text.size()), bytes.data(), size, nullptr, nullptr);
    return bytes;
}

std::optional<std::wstring> applicationPath()
{
    std::wstring path(32768, L'\0');
    const DWORD length = GetModuleFileNameW(nullptr, path.data(), DWORD(path.size()));
    if (length == 0 || length >= path.size()) return std::nullopt;
    path.resize(length);
    const auto slash = path.find_last_of(L"\\/");
    if (slash == std::wstring::npos) return std::nullopt;
    return path.substr(0, slash + 1) + L"Devour.exe";
}

// Private GUI handoff. This short-lived child returns after ShellExecuteExW
// starts Windows Installer. Exiting promptly breaks the live process chain
// from the GUI before the MSI's taskkill /T cleanup.
int launchGithubMsi(const std::wstring& msi, const std::wstring& expectedSid, const std::wstring& desktop,
    const std::wstring& pinText)
{
    if (msi.size() < 7 || msi[1] != L':' || msi[2] != L'\\' || msi.back() == L'\\' ||
        !msi.ends_with(L".msi") || msi.find(L'"') != std::wstring::npos) return ERROR_INVALID_PARAMETER;
    if (desktop.empty() || desktop.size() > 31 ||
        desktop.find_first_not_of(L"0123456789:") != std::wstring::npos) return ERROR_INVALID_PARAMETER;
    if (pinText.empty() || pinText.size() > 20 ||
        pinText.find_first_not_of(L"0123456789") != std::wstring::npos) return ERROR_INVALID_HANDLE;
    UINT_PTR pinValue = 0;
    try { pinValue = static_cast<UINT_PTR>(std::stoull(pinText)); }
    catch (...) { return ERROR_INVALID_HANDLE; }
    const auto pin = reinterpret_cast<HANDLE>(pinValue);
    if (!pin || pin == INVALID_HANDLE_VALUE || !SetHandleInformation(pin, HANDLE_FLAG_INHERIT, 0))
        return ERROR_INVALID_HANDLE;
    const std::unique_ptr<void, decltype(&CloseHandle)> pinOwner(pin, CloseHandle);
    const auto package = CreateFileW(msi.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (package == INVALID_HANDLE_VALUE) return ERROR_FILE_NOT_FOUND;
    const std::unique_ptr<void, decltype(&CloseHandle)> packageOwner(package, CloseHandle);
    BY_HANDLE_FILE_INFORMATION inherited{}, actual{};
    if (!GetFileInformationByHandle(pin, &inherited) || !GetFileInformationByHandle(package, &actual) ||
        (actual.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) ||
        actual.dwVolumeSerialNumber != inherited.dwVolumeSerialNumber ||
        actual.nFileIndexHigh != inherited.nFileIndexHigh || actual.nFileIndexLow != inherited.nFileIndexLow)
        return ERROR_INVALID_HANDLE;
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return ERROR_ACCESS_DENIED;
    DWORD size = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &size);
    std::vector<unsigned char> buffer(size);
    const bool read = size && GetTokenInformation(token, TokenUser, buffer.data(), size, &size);
    CloseHandle(token);
    if (!read) return ERROR_ACCESS_DENIED;
    LPWSTR text = nullptr;
    if (!ConvertSidToStringSidW(reinterpret_cast<const TOKEN_USER*>(buffer.data())->User.Sid, &text))
        return ERROR_ACCESS_DENIED;
    const std::wstring sid(text);
    LocalFree(text);
    if (sid != expectedSid) return ERROR_ACCESS_DENIED;

    wchar_t system[MAX_PATH]{};
    const auto length = GetSystemDirectoryW(system, MAX_PATH);
    if (!length || length >= MAX_PATH) return ERROR_PATH_NOT_FOUND;
    const auto installer = std::wstring(system) + L"\\msiexec.exe";
    const auto args = L"/i \"" + msi + L"\" /passive /norestart DEVOUR_TARGET_USER_SID=" + sid +
        L" DEVOUR_UPDATE_GUI_PROCESS=" + desktop;
    const HRESULT com = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    SHELLEXECUTEINFOW launch{};
    launch.cbSize = sizeof(launch);
    launch.fMask = SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI;
    launch.lpVerb = L"runas";
    launch.lpFile = installer.c_str();
    launch.lpParameters = args.c_str();
    launch.nShow = SW_SHOWNORMAL;
    const DWORD result = ShellExecuteExW(&launch) ? ERROR_SUCCESS : GetLastError();
    if (SUCCEEDED(com)) CoUninitialize();
    return result == ERROR_SUCCESS || result == ERROR_CANCELLED ? static_cast<int>(result) : ERROR_INSTALL_FAILURE;
}

// CommandLineToArgvW / CRT quoting rules.
void appendQuoted(std::wstring& line, const std::wstring& argument)
{
    if (!line.empty()) line.push_back(L' ');
    if (!argument.empty() && argument.find_first_of(L" \t\n\v\"") == std::wstring::npos) {
        line += argument;
        return;
    }
    line.push_back(L'"');
    for (auto it = argument.begin();; ++it) {
        std::size_t backslashes = 0;
        while (it != argument.end() && *it == L'\\') { ++it; ++backslashes; }
        if (it == argument.end()) { line.append(backslashes * 2, L'\\'); break; }
        if (*it == L'"') { line.append(backslashes * 2 + 1, L'\\'); line.push_back(L'"'); }
        else { line.append(backslashes, L'\\'); line.push_back(*it); }
    }
    line.push_back(L'"');
}

// Writes UTF-8 to a console as UTF-16 (correct non-ASCII text in any code
// page) and as raw bytes to a file or pipe. Incomplete trailing sequences are
// carried to the next chunk.
class Forwarder {
public:
    explicit Forwarder(DWORD which) : handle_(GetStdHandle(which))
    {
        DWORD mode = 0;
        console_ = handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE && GetConsoleMode(handle_, &mode);
    }
    void write(const char* data, std::size_t size)
    {
        if (handle_ == nullptr || handle_ == INVALID_HANDLE_VALUE) return;
        if (!console_) {
            DWORD written = 0;
            WriteFile(handle_, data, DWORD(size), &written, nullptr);
            return;
        }
        carry_.append(data, size);
        std::size_t complete = carry_.size();
        // Step back over an unfinished UTF-8 sequence at the end.
        for (std::size_t back = 1; back <= 3 && back <= carry_.size(); ++back) {
            const auto byte = static_cast<unsigned char>(carry_[carry_.size() - back]);
            if ((byte & 0xC0U) == 0x80U) continue;
            const std::size_t need = byte >= 0xF0U ? 4 : byte >= 0xE0U ? 3 : byte >= 0xC0U ? 2 : 1;
            if (need > back) complete = carry_.size() - back;
            break;
        }
        const auto wide = widen(carry_.substr(0, complete));
        carry_.erase(0, complete);
        DWORD written = 0;
        if (!wide.empty()) WriteConsoleW(handle_, wide.data(), DWORD(wide.size()), &written, nullptr);
    }
    void flush()
    {
        if (!carry_.empty()) {
            std::string rest;
            rest.swap(carry_);
            const auto wide = widen(rest);
            DWORD written = 0;
            if (!wide.empty()) WriteConsoleW(handle_, wide.data(), DWORD(wide.size()), &written, nullptr);
        }
    }

private:
    HANDLE handle_{};
    bool console_{};
    std::string carry_;
};

void pump(HANDLE source, Forwarder* target)
{
    char buffer[4096];
    DWORD read = 0;
    while (ReadFile(source, buffer, sizeof buffer, &read, nullptr) && read > 0) target->write(buffer, read);
    target->flush();
}

std::atomic<HANDLE> runningChild{nullptr};
std::atomic<HANDLE> childStdin{nullptr};
constexpr DWORD CleanStopGraceMs = 60000;

BOOL WINAPI onConsoleControl(DWORD event)
{
    if (event == CTRL_C_EVENT || event == CTRL_BREAK_EVENT || event == CTRL_CLOSE_EVENT) {
        // The application has no console of its own and cannot see Ctrl+C.
        // A held connection is asked to disconnect cleanly by closing its
        // stdin pipe (it also closes by itself if this launcher dies). Only if
        // that does not finish in time, or for one-shot commands, is the
        // process ended; the agent owns any tunnel and its cleanup.
        if (HANDLE input = childStdin.exchange(nullptr)) {
            CloseHandle(input);
            std::fputs("\ndisconnecting...\n", stderr);
            std::thread([] {
                Sleep(CleanStopGraceMs);
                if (HANDLE child = runningChild.load()) TerminateProcess(child, 130);
            }).detach();
        } else if (HANDLE child = runningChild.load()) {
            TerminateProcess(child, 130);
        }
        return TRUE;
    }
    return FALSE;
}

std::optional<std::string> readAccessKey(const CliPlan& plan)
{
    if (!plan.inlineAccessKey.empty()) return trimmed(plan.inlineAccessKey);
    HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode = 0;
    if (input != nullptr && input != INVALID_HANDLE_VALUE && GetConsoleMode(input, &mode)) {
        std::fputs("Access key: ", stderr);
        std::fflush(stderr);
        SetConsoleMode(input, (mode & ~DWORD(ENABLE_ECHO_INPUT)) | ENABLE_LINE_INPUT);
        std::wstring line;
        wchar_t buffer[256];
        DWORD read = 0;
        while (ReadConsoleW(input, buffer, 256, &read, nullptr) && read > 0) {
            line.append(buffer, read);
            if (line.find(L'\n') != std::wstring::npos) break;
        }
        SetConsoleMode(input, mode);
        std::fputs("\n", stderr);
        return trimmed(narrow(line.substr(0, line.find_first_of(L"\r\n"))));
    }
    std::string line;
    if (!std::getline(std::cin, line)) return std::nullopt;
    return trimmed(line);
}

int run(const std::vector<std::string>& arguments, const std::optional<std::string>& standardInput,
    bool keepStdinOpen)
{
    const auto application = applicationPath();
    if (!application || GetFileAttributesW(application->c_str()) == INVALID_FILE_ATTRIBUTES) {
        std::fputs("devour-cli: Devour.exe was not found next to devour-cli.exe; reinstall Devour\n", stderr);
        return 127;
    }
    std::wstring commandLine;
    appendQuoted(commandLine, *application);
    for (const auto& argument : arguments) appendQuoted(commandLine, widen(argument));

    SECURITY_ATTRIBUTES inherit{sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE};
    HANDLE outRead{}, outWrite{}, errRead{}, errWrite{}, inRead{}, inWrite{};
    if (!CreatePipe(&outRead, &outWrite, &inherit, 0) || !CreatePipe(&errRead, &errWrite, &inherit, 0) ||
        !CreatePipe(&inRead, &inWrite, &inherit, 0)) {
        std::fputs("devour-cli: cannot create pipes\n", stderr);
        return 125;
    }
    SetHandleInformation(outRead, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(errRead, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(inWrite, HANDLE_FLAG_INHERIT, 0);

    if (arguments == std::vector<std::string>{"--mcp"}) {
        HANDLE parentInput{};
        const auto process = GetCurrentProcess();
        if (!DuplicateHandle(process, GetStdHandle(STD_INPUT_HANDLE), process, &parentInput,
                0, TRUE, DUPLICATE_SAME_ACCESS)) {
            CloseHandle(inRead); CloseHandle(inWrite);
            CloseHandle(outRead); CloseHandle(outWrite);
            CloseHandle(errRead); CloseHandle(errWrite);
            return 125;
        }
        CloseHandle(inRead);
        inRead = parentInput;
    }

    STARTUPINFOW startup{};
    startup.cb = sizeof startup;
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdInput = inRead;
    startup.hStdOutput = outWrite;
    startup.hStdError = errWrite;
    PROCESS_INFORMATION process{};
    SetConsoleCtrlHandler(onConsoleControl, TRUE);
    const BOOL started = CreateProcessW(application->c_str(), commandLine.data(), nullptr, nullptr, TRUE,
        CREATE_UNICODE_ENVIRONMENT, nullptr, nullptr, &startup, &process);
    CloseHandle(outWrite);
    CloseHandle(errWrite);
    CloseHandle(inRead);
    if (!started) {
        CloseHandle(outRead);
        CloseHandle(errRead);
        CloseHandle(inWrite);
        std::fprintf(stderr, "devour-cli: cannot start Devour.exe (error %lu)\n", GetLastError());
        return 126;
    }
    runningChild.store(process.hProcess);
    CloseHandle(process.hThread);
    if (standardInput) {
        const std::string line = *standardInput + "\n";
        DWORD written = 0;
        WriteFile(inWrite, line.data(), DWORD(line.size()), &written, nullptr);
    }
    if (keepStdinOpen) {
        childStdin.store(inWrite);
    } else {
        CloseHandle(inWrite);
    }

    Forwarder out(STD_OUTPUT_HANDLE), err(STD_ERROR_HANDLE);
    std::thread errPump(pump, errRead, &err);
    pump(outRead, &out);
    errPump.join();
    WaitForSingleObject(process.hProcess, INFINITE);
    DWORD code = 1;
    GetExitCodeProcess(process.hProcess, &code);
    if (HANDLE input = childStdin.exchange(nullptr)) CloseHandle(input);
    runningChild.store(nullptr);
    CloseHandle(process.hProcess);
    CloseHandle(outRead);
    CloseHandle(errRead);
    return int(code);
}

#else

std::optional<std::string> applicationPath()
{
    std::string path(PATH_MAX, '\0');
    const ssize_t length = readlink("/proc/self/exe", path.data(), path.size() - 1);
    if (length <= 0) return std::nullopt;
    path.resize(std::size_t(length));
    const auto slash = path.rfind('/');
    if (slash == std::string::npos) return std::nullopt;
    return path.substr(0, slash + 1) + "Devour";
}

std::optional<std::string> readAccessKey(const CliPlan& plan)
{
    if (!plan.inlineAccessKey.empty()) return trimmed(plan.inlineAccessKey);
    std::string line;
    if (isatty(STDIN_FILENO)) {
        std::fputs("Access key: ", stderr);
        std::fflush(stderr);
        termios saved{};
        const bool terminal = tcgetattr(STDIN_FILENO, &saved) == 0;
        if (terminal) {
            termios silent = saved;
            silent.c_lflag &= tcflag_t(~ECHO);
            tcsetattr(STDIN_FILENO, TCSAFLUSH, &silent);
        }
        const bool ok = static_cast<bool>(std::getline(std::cin, line));
        if (terminal) tcsetattr(STDIN_FILENO, TCSAFLUSH, &saved);
        std::fputs("\n", stderr);
        if (!ok) return std::nullopt;
        return trimmed(line);
    }
    if (!std::getline(std::cin, line)) return std::nullopt;
    return trimmed(line);
}

volatile std::sig_atomic_t heldWriter = -1;

void closeHeldInput(int) noexcept
{
    // sigaction blocks the other stop signals until this handler returns.
    const int writer = heldWriter;
    heldWriter = -1;
    if (writer >= 0) {
        const int savedError = errno;
        close(writer);
        errno = savedError;
    }
}

int waitForChild(const pid_t child)
{
    int status = 0;
    pid_t waited;
    do {
        waited = waitpid(child, &status, 0);
    } while (waited < 0 && errno == EINTR);
    if (waited != child) return 1;
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
    return 1;
}

int run(const std::vector<std::string>& arguments, const std::optional<std::string>& standardInput,
     bool keepStdinOpen)
{
    const auto application = applicationPath();
    if (!application || access(application->c_str(), X_OK) != 0) {
        std::fputs("devour-cli: Devour was not found next to devour-cli; reinstall Devour\n", stderr);
        return 127;
    }
    // A finite hold also owns a live session until its normal Stop finishes.
    keepStdinOpen = !standardInput && (keepStdinOpen ||
        std::find(arguments.begin(), arguments.end(), "--connect") != arguments.end());
    std::vector<char*> argv;
    argv.push_back(const_cast<char*>(application->c_str()));
    for (const auto& argument : arguments) argv.push_back(const_cast<char*>(argument.c_str()));
    argv.push_back(nullptr);
    if (!standardInput && !keepStdinOpen) {
        execv(application->c_str(), argv.data());
        std::perror("devour-cli: cannot start Devour");
        return 126;
    }
    int channel[2];
    if (pipe2(channel, O_CLOEXEC) != 0) {
        std::perror("devour-cli: pipe");
        return 125;
    }
    sigset_t stopSignals;
    if (keepStdinOpen) {
        sigemptyset(&stopSignals);
        for (const int signal : devour::cli_launcher::LinuxHeldStopSignals) sigaddset(&stopSignals, signal);
        // Publish the writer and fork before a signal can close the descriptor.
        if (sigprocmask(SIG_BLOCK, &stopSignals, nullptr) != 0) {
            std::perror("devour-cli: cannot block stop signals");
            return 125;
        }
        heldWriter = channel[1];
        struct sigaction action {};
        action.sa_handler = closeHeldInput;
        action.sa_mask = stopSignals;
        for (const int signal : devour::cli_launcher::LinuxHeldStopSignals) {
            if (sigaction(signal, &action, nullptr) != 0) {
                std::perror("devour-cli: cannot handle stop signals");
                return 125;
            }
        }
    }
    const pid_t child = fork();
    if (child < 0) {
        std::perror("devour-cli: fork");
        return 125;
    }
    if (child == 0) {
        close(channel[1]);
        const int input = channel[0] == STDIN_FILENO ? fcntl(STDIN_FILENO, F_SETFD, 0)
                                                     : dup2(channel[0], STDIN_FILENO);
        if (input < 0) {
            std::perror("devour-cli: cannot attach Devour input");
            _exit(126);
        }
        if (channel[0] != STDIN_FILENO) close(channel[0]);
        if (keepStdinOpen && ::setenv(devour::cli_launcher::LinuxHeldInputEnvironment, "1", 1) != 0) {
            std::perror("devour-cli: cannot mark Devour lifetime pipe");
            _exit(126);
        }
        // The exec resets handlers. Devour unblocks these signals only after
        // installing its own handlers, so an early group signal stays pending.
        execv(application->c_str(), argv.data());
        std::perror("devour-cli: cannot start Devour");
        _exit(126);
    }
    close(channel[0]);
    if (keepStdinOpen) {
        if (sigprocmask(SIG_UNBLOCK, &stopSignals, nullptr) != 0) {
            const int savedError = errno;
            closeHeldInput(0);
            errno = savedError;
            std::perror("devour-cli: cannot unblock stop signals");
        }
        return waitForChild(child);
    }
    std::signal(SIGPIPE, SIG_IGN);
    const std::string line = *standardInput + "\n";
    for (std::size_t offset = 0; offset < line.size();) {
        const ssize_t written = write(channel[1], line.data() + offset, line.size() - offset);
        if (written < 0 && errno == EINTR) continue;
        if (written <= 0) break;
        offset += std::size_t(written);
    }
    close(channel[1]);
    return waitForChild(child);
}

#endif

} // namespace

int main(int argc, char** argv)
{
#ifndef _WIN32
    // The supervising launcher and its child both belong to the invoking
    // user, including for direct signals to a process started through sudo.
    if (!devour::client::linux_desktop::adoptInvokingUser("devour-cli")) return 77;
#endif
    std::vector<std::string> arguments;
#ifdef _WIN32
    // UTF-8 arguments regardless of the console code page.
    int count = 0;
    if (LPWSTR* wide = CommandLineToArgvW(GetCommandLineW(), &count)) {
        for (int index = 1; index < count; ++index) arguments.push_back(narrow(wide[index]));
        LocalFree(wide);
    }
    (void)argc;
    (void)argv;
#else
    for (int index = 1; index < argc; ++index) arguments.emplace_back(argv[index]);
#endif
#ifdef _WIN32
    if (arguments.size() == 5 && arguments.front() == "--launch-github-msi")
        return launchGithubMsi(widen(arguments[1]), widen(arguments[2]), widen(arguments[3]), widen(arguments[4]));
#endif
    const auto plan = devour::cli_launcher::planCommand(arguments);
    switch (plan.kind) {
    case CliPlan::Kind::Help:
        std::fwrite(devour::cli_launcher::HelpText.data(), 1, devour::cli_launcher::HelpText.size(), stdout);
        return arguments.empty() ? 2 : 0;
    case CliPlan::Kind::Version:
        std::printf("devour-cli %s\n", DEVOUR_CLI_VERSION);
        return 0;
    case CliPlan::Kind::Error:
        std::fprintf(stderr, "devour-cli: %s\n", plan.error.c_str());
        return 2;
    case CliPlan::Kind::Run:
        break;
    }
    std::optional<std::string> standardInput;
    if (plan.readsAccessKey) {
        standardInput = readAccessKey(plan);
        if (!standardInput || standardInput->empty()) {
            std::fputs("devour-cli: no access key was given\n", stderr);
            return 2;
        }
    }
    return run(plan.applicationArguments, standardInput, plan.keepsStdinOpen);
}
