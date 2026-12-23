#include "agent/windows/WindowsSignInLaunch.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <iostream>
#include <mutex>
#include <stdexcept>
#include <string>
#include <vector>

using namespace devour::agent;
using namespace std::chrono_literals;

namespace {

void expect(const bool value, const char* reason)
{
    if (!value) throw std::runtime_error(reason);
}

const std::wstring Executable = L"C:\\Program Files\\Devour\\bin\\Devour.exe";
const std::wstring Entry = L"\"" + Executable + L"\" --at-sign-in";

void onlyTheApplicationsOwnEnabledEntryLaunches()
{
    expect(signInEntryRequestsLaunch(Entry, {}, Executable), "the entry the application writes launches");
    expect(signInEntryRequestsLaunch(L"\"c:\\program files\\devour\\BIN\\devour.exe\" --at-sign-in", {}, Executable),
        "Windows paths compare without case");
    expect(signInEntryRequestsLaunch(Entry, {0x02U, 0U, 0U, 0U}, Executable), "Task Manager marks enabled with an even byte");
    expect(!signInEntryRequestsLaunch(Entry, {0x03U, 0U, 0U, 0U}, Executable), "an entry disabled in Task Manager stays off");
    for (const auto& other : {std::wstring{}, Executable, L"\"" + Executable + L"\"", Entry + L" --extra",
             L" " + Entry, std::wstring(L"\"C:\\Users\\Someone\\Tools\\bin\\\\Devour.exe\" --at-sign-in"),
             std::wstring(L"\"D:\\Program Files\\Devour\\bin\\Devour.exe\" --at-sign-in")}) {
        expect(!signInEntryRequestsLaunch(other, {}, Executable), "a missing or foreign entry is not ours to start");
    }
    expect(!signInEntryRequestsLaunch(Entry, {}, {}), "an unknown install path never matches");
}

struct Fixture {
    std::mutex mutex;
    std::condition_variable changed;
    std::vector<DWORD> launches;
    std::vector<SignInLaunchAttempt> answers;
    std::vector<unsigned> finished;
    std::vector<SignInLaunchState> results;
    std::vector<DWORD> recent;

    SignInLaunchApi api()
    {
        return {
            [this] { return recent; },
            [this](const DWORD session) {
                const std::lock_guard lock(mutex);
                launches.push_back(session);
                return launches.size() <= answers.size() ? answers[launches.size() - 1U]
                                                         : SignInLaunchAttempt{SignInLaunchState::Launched, 0U};
            },
            [this](const SignInLaunchAttempt& result, const unsigned attempts) {
                { const std::lock_guard lock(mutex); results.push_back(result.state); finished.push_back(attempts); }
                changed.notify_all();
            },
        };
    }
    bool waitFinished(const std::size_t count)
    {
        std::unique_lock lock(mutex);
        return changed.wait_for(lock, 10s, [&] { return finished.size() >= count; });
    }
};

void signInStartsTheApplicationOnce()
{
    Fixture fixture;
    SignInLauncher launcher(fixture.api(), 1ms);
    launcher.start();
    launcher.queue()->signedIn(3U);
    expect(fixture.waitFinished(1U), "a sign-in is answered");
    const std::lock_guard lock(fixture.mutex);
    expect(fixture.launches == std::vector<DWORD>{3U} && fixture.finished.front() == 1U, "one sign-in is one launch");
}

void signInBeforeTheServiceIsNotMissed()
{
    Fixture fixture;
    fixture.recent = {1U};
    SignInLauncher launcher(fixture.api(), 1ms);
    // The notification for the same sign-in can arrive before the worker looks.
    launcher.queue()->signedIn(1U);
    launcher.start();
    expect(fixture.waitFinished(1U), "a sign-in older than the service is answered");
    std::this_thread::sleep_for(20ms);
    const std::lock_guard lock(fixture.mutex);
    expect(fixture.launches == std::vector<DWORD>{1U}, "the same queued sign-in is not launched twice");
}

void aProfileStillLoadingIsRetriedAndARefusalIsNot()
{
    Fixture fixture;
    fixture.answers = {{SignInLaunchState::Retry, ERROR_FILE_NOT_FOUND}, {SignInLaunchState::Retry, ERROR_NO_TOKEN},
        {SignInLaunchState::Launched, 0U}, {SignInLaunchState::NotRequested, 0U}};
    SignInLauncher launcher(fixture.api(), 1ms);
    launcher.start();
    launcher.queue()->signedIn(1U);
    expect(fixture.waitFinished(1U), "the launch follows the profile");
    launcher.queue()->signedIn(2U);
    expect(fixture.waitFinished(2U), "the next sign-in is answered too");
    const std::lock_guard lock(fixture.mutex);
    expect(fixture.launches == std::vector<DWORD>{1U, 1U, 1U, 2U}, "only an unfinished sign-in is retried");
    expect(fixture.finished == std::vector<unsigned>{3U, 1U}, "attempts are reported");
}

void retriesAreBounded()
{
    Fixture fixture;
    fixture.answers.assign(SignInLauncher::MaximumAttempts, {SignInLaunchState::Retry, ERROR_NO_TOKEN});
    SignInLauncher launcher(fixture.api(), 1ms);
    launcher.start();
    launcher.queue()->signedIn(1U);
    expect(fixture.waitFinished(1U), "an impossible launch ends");
    const std::lock_guard lock(fixture.mutex);
    expect(fixture.finished.front() == SignInLauncher::MaximumAttempts &&
        fixture.results.front() == SignInLaunchState::Retry, "the last refusal is reported after the final attempt");
}

void stoppingTheServiceDoesNotWaitForARetry()
{
    Fixture fixture;
    fixture.answers.assign(SignInLauncher::MaximumAttempts, {SignInLaunchState::Retry, ERROR_NO_TOKEN});
    const auto started = std::chrono::steady_clock::now();
    {
        SignInLauncher launcher(fixture.api(), 1min);
        launcher.start();
        launcher.queue()->signedIn(1U);
        expect(fixture.waitFinished(0U), "fixture is alive");
        std::this_thread::sleep_for(20ms);
    }
    expect(std::chrono::steady_clock::now() - started < 5s, "a stop interrupts the wait between attempts");
}

} // namespace

int main()
{
    try {
        onlyTheApplicationsOwnEnabledEntryLaunches();
        signInStartsTheApplicationOnce();
        signInBeforeTheServiceIsNotMissed();
        aProfileStillLoadingIsRetriedAndARefusalIsNot();
        retriesAreBounded();
        stoppingTheServiceDoesNotWaitForARetry();
        std::cout << "PASS sign-in launch\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "FAIL " << error.what() << '\n';
        return 1;
    }
}
