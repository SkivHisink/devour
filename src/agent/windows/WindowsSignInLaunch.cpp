#include "agent/windows/WindowsSignInLaunch.h"

#include "diagnostics/DiagnosticLog.h"
#include "packaging/windows/InteractiveUserLaunch.h"

#include <algorithm>
#include <filesystem>
#include <optional>
#include <string>
#include <utility>

namespace devour::agent {
namespace {

using namespace devour::setup::interactive_launch_detail;

constexpr wchar_t RunPath[] = L"\\Software\\Microsoft\\Windows\\CurrentVersion\\Run";
constexpr wchar_t StartupApprovedPath[] =
    L"\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run";

// An absent value is empty. Any other failure is a reason to try again.
std::vector<unsigned char> userValue(const std::wstring& path, const DWORD types)
{
    std::vector<unsigned char> value(65536U);
    auto size = static_cast<DWORD>(value.size());
    const auto status = RegGetValueW(HKEY_USERS, path.c_str(), L"Devour", types | RRF_NOEXPAND,
        nullptr, value.data(), &size);
    if (status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND ||
        status == ERROR_UNSUPPORTED_TYPE) return {};
    require(status == ERROR_SUCCESS, static_cast<DWORD>(status));
    value.resize(size);
    return value;
}

bool launchRequested(const std::wstring& sid, const std::wstring& executable)
{
    const auto run = userValue(sid + RunPath, RRF_RT_REG_SZ);
    if (run.size() < sizeof(wchar_t)) return false;
    const std::wstring_view command(reinterpret_cast<const wchar_t*>(run.data()),
        run.size() / sizeof(wchar_t) - 1U);
    return signInEntryRequestsLaunch(command,
        userValue(sid + StartupApprovedPath, RRF_RT_REG_BINARY), executable);
}

// The service runs from its own protected directory, so the application is
// found where the installer puts it. Portable copies keep Explorer's start.
std::filesystem::path clientExecutable()
{
    PWSTR folder = nullptr;
    const auto status = SHGetKnownFolderPath(FOLDERID_ProgramFiles, KF_FLAG_DEFAULT, nullptr, &folder);
    struct Free { PWSTR value; ~Free() { CoTaskMemFree(value); } } free{folder};
    require(SUCCEEDED(status) && folder && *folder, ERROR_PATH_NOT_FOUND);
    return std::filesystem::path(folder) / L"Devour" / L"bin" / L"Devour.exe";
}

// The installer borrows Explorer as the parent process. At sign-in Explorer
// may not exist yet, so the session's own token selects the user instead; it
// takes the place of the parent. Every other check is the installer's.
struct SignInProcessNative : DesktopProcessNative {
    bool parentAlive(HANDLE) const { return true; }
    // Explorer's token is readable by its user, the session's is not. Without
    // this the application could not name its own account, and the second start
    // from Explorer would open another instance.
    void prepareChildSecurity(const PROCESS_INFORMATION&, HANDLE user, HANDLE childToken) const
    {
        const auto text = L"D:P(A;;0xf01ff;;;" + tokenSid(user) +
            L")(A;;0xf01ff;;;SY)(A;;0xf01ff;;;BA)S:(ML;;NW;;;ME)";
        Local descriptor;
        native(ConvertStringSecurityDescriptorToSecurityDescriptorW(text.c_str(), SDDL_REVISION_1,
            reinterpret_cast<PSECURITY_DESCRIPTOR*>(&descriptor.value), nullptr) != FALSE);
        TokenObjectSecurityNative{}.apply(childToken,
            DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION, descriptor.value);
    }
    PROCESS_INFORMATION create(HANDLE user, const std::filesystem::path& executable,
        const std::wstring& commandText, LPVOID environment, const DesktopProcessParameters& parameters) const
    {
        InteractiveObjectSecurity security(parameters.securitySid);
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        std::wstring desktop(parameters.desktop);
        startup.lpDesktop = desktop.data();
        std::wstring command(commandText);
        PROCESS_INFORMATION child{};
        native(CreateProcessAsUserW(user, executable.c_str(), command.data(), &security.attributes,
            &security.attributes, parameters.inheritHandles,
            parameters.creationFlags & ~EXTENDED_STARTUPINFO_PRESENT, environment,
            executable.parent_path().c_str(), &startup, &child) != FALSE);
        return child;
    }
};

struct SignInLaunchNative : DesktopLaunchNative {
    PROCESS_INFORMATION start(HANDLE user, HANDLE token, const std::wstring& sid, const DWORD session,
        const std::filesystem::path& executable, const std::wstring& command, LPVOID environment,
        const DesktopProcessParameters& parameters) const
    {
        SignInProcessNative api;
        return startDesktopProcessChecked(api, user, token, sid, session, executable,
            command, environment, parameters);
    }
};

SignInLaunchAttempt launchForSession(const DWORD session) noexcept
{
    try {
        Handle token;
        native(WTSQueryUserToken(session, &token.value) != FALSE);
        const auto facts = tokenFacts(token.value);
        // Without UAC the desktop itself is elevated. Explorer's start is then
        // the only one that matches it.
        if (!setup::interactiveLaunchTokenAllowed(facts, facts.sid, session))
            return {SignInLaunchState::NotRequested, ERROR_BAD_TOKEN_TYPE};
        // The hive can load a moment after the sign-in is announced. This
        // throws until it does, so an unloaded hive is not an absent entry.
        const LoadedInteractiveProfile profile(token.value, facts.sid);
        const auto executable = clientExecutable();
        if (!launchRequested(facts.sid, executable.wstring())) return {SignInLaunchState::NotRequested, 0U};
        SignInLaunchNative api;
        const auto child = prepareAndStartDesktopProcess(api, token.value, token.value, facts.sid, session,
            executable, L"\"" + executable.wstring() + L"\" --at-sign-in");
        CloseHandle(child.hThread);
        CloseHandle(child.hProcess);
        return {SignInLaunchState::Launched, 0U};
    } catch (const Failure& failure) {
        return {SignInLaunchState::Retry, failure.error};
    } catch (...) {
        return {SignInLaunchState::Retry, ERROR_GEN_FAILURE};
    }
}

std::vector<DWORD> recentlySignedInSessions()
{
    constexpr LONGLONG RecentSignIn = 120LL * 10'000'000LL;
    std::vector<DWORD> recent;
    PWTS_SESSION_INFOW rows = nullptr;
    DWORD count = 0U;
    if (!WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0U, 1U, &rows, &count)) return recent;
    for (DWORD index = 0U; index < count; ++index) {
        if (rows[index].State != WTSActive || rows[index].SessionId == 0U) continue;
        LPWSTR buffer = nullptr;
        DWORD bytes = 0U;
        if (!WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, rows[index].SessionId,
                WTSSessionInfo, &buffer, &bytes)) continue;
        if (bytes >= sizeof(WTSINFOW)) {
            const auto* info = reinterpret_cast<const WTSINFOW*>(buffer);
            const auto age = info->CurrentTime.QuadPart - info->LogonTime.QuadPart;
            if (info->LogonTime.QuadPart > 0 && age >= 0 && age <= RecentSignIn)
                recent.push_back(rows[index].SessionId);
        }
        WTSFreeMemory(buffer);
    }
    WTSFreeMemory(rows);
    return recent;
}

} // namespace

bool signInEntryRequestsLaunch(const std::wstring_view runCommand,
    const std::vector<unsigned char>& startupApproved, const std::wstring_view executable) noexcept
{
    constexpr std::wstring_view arguments = L"\" --at-sign-in";
    if (executable.empty() || runCommand.size() != executable.size() + arguments.size() + 1U ||
        runCommand.front() != L'"' || !runCommand.ends_with(arguments)) return false;
    const auto path = runCommand.substr(1U, executable.size());
    if (CompareStringOrdinal(path.data(), static_cast<int>(path.size()), executable.data(),
            static_cast<int>(executable.size()), TRUE) != CSTR_EQUAL) return false;
    // Task Manager marks a disabled entry with an odd first byte.
    return startupApproved.empty() || (startupApproved.front() & 1U) == 0U;
}

SignInLaunchApi nativeSignInLaunchApi()
{
    return {recentlySignedInSessions, launchForSession,
        [](const SignInLaunchAttempt& result, const unsigned attempts) {
            diagnostics::record(diagnostics::Event::RuntimeFailure, {
                {diagnostics::Field::Operation, 788U},
                {diagnostics::Field::NativeSubstep, static_cast<std::uint64_t>(result.state)},
                {diagnostics::Field::Error, result.error},
                {diagnostics::Field::Count, attempts},
                {diagnostics::Field::Success, result.state != SignInLaunchState::Retry},
            });
        }};
}

SignInLauncher::SignInLauncher(SignInLaunchApi api, const std::chrono::milliseconds retryDelay)
    : api_(std::move(api)), retryDelay_(retryDelay)
{
}

void SignInLauncher::start()
{
    worker_ = std::jthread([this](const std::stop_token stop) { run(stop); });
}

void SignInQueue::signedIn(const DWORD session) noexcept
{
    try {
        const std::lock_guard lock(mutex_);
        if (launching_ == session || std::ranges::find(requests_, session, &Request::session) != requests_.end())
            return;
        requests_.push_back({.session = session});
    } catch (...) { return; }
    wake_.notify_all();
}

void SignInLauncher::run(const std::stop_token stop)
{
    try {
        auto& queue = *queue_;
        for (const auto session : api_.recentSessions()) queue.signedIn(session);
        std::unique_lock lock(queue.mutex_);
        while (queue.wake_.wait(lock, stop, [&] { return !queue.requests_.empty(); }) && !stop.stop_requested()) {
            // One session's profile can load for half a minute: the others are
            // started in between, each on its own schedule.
            const auto next = std::ranges::min_element(queue.requests_, {}, &SignInQueue::Request::due);
            if (const auto due = next->due; due > std::chrono::steady_clock::now()) {
                (void)queue.wake_.wait_until(lock, stop, due, [&] {
                    return std::ranges::any_of(queue.requests_, [&](const auto& request) { return request.due < due; });
                });
                continue;
            }
            auto request = *next;
            queue.requests_.erase(next);
            queue.launching_ = request.session;
            lock.unlock();
            request.last = api_.launch(request.session);
            const bool finished = ++request.attempts == MaximumAttempts ||
                request.last.state != SignInLaunchState::Retry;
            lock.lock();
            queue.launching_.reset();
            if (!finished) {
                request.due = std::chrono::steady_clock::now() + retryDelay_;
                queue.requests_.push_back(request);
                continue;
            }
            lock.unlock();
            api_.finished(request.last, request.attempts);
            lock.lock();
        }
        const auto unfinished = std::exchange(queue.requests_, {});
        lock.unlock();
        for (const auto& request : unfinished) {
            if (request.attempts != 0U) api_.finished(request.last, request.attempts);
        }
    } catch (...) {
        // Explorer still starts the application; the VPN service continues.
    }
}

} // namespace devour::agent
