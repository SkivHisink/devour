#include "app/WindowsUsersController.h"

#include <QCoreApplication>
#include <QVariantMap>

#include <functional>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {
using namespace devour::app;

constexpr const char* SidA = "S-1-5-21-1111111111-2222222222-3333333333-1001";
constexpr const char* SidB = "S-1-5-21-1111111111-2222222222-3333333333-1002";

void expect(const bool condition, const std::string& message)
{
    if (!condition) throw std::runtime_error(message);
}

WindowsUserAccountRow row(const char* sid, const QString& name, const bool allowed)
{ return {.sid = QString::fromLatin1(sid), .displayName = name, .allowed = allowed}; }

class FakeRuntime final : public IWindowsUsersRuntime {
public:
    WindowsUsersRuntimeListResult listResult{
        .available = true,
        .administrator = true,
        .users = {row(SidA, QStringLiteral("<b>Alice</b>"), true), row(SidB, QStringLiteral("Bob & Co"), false)},
        .error = WindowsUsersRuntimeError::None,
    };
    WindowsUsersRuntimeError applyResult{WindowsUsersRuntimeError::None};
    WindowsUsersController* reentrantController{nullptr};
    unsigned listCalls{0U};
    unsigned applyCalls{0U};
    unsigned cancelCalls{0U};
    QString lastSid;
    bool lastAllow{false};

    WindowsUsersRuntimeListResult listLocalUsers() override
    {
        ++listCalls;
        return listResult;
    }

    WindowsUsersRuntimeError applyAllowedUserChange(const QString& sid, const bool allow) override
    {
        ++applyCalls;
        lastSid = sid;
        lastAllow = allow;
        if (reentrantController) {
            expect(!reentrantController->reload(), "busy apply allowed reentrant reload");
            expect(!reentrantController->requestChange(QString::fromLatin1(SidB), true),
                   "busy apply allowed reentrant request change");
        }
        return applyResult;
    }

    void cancel() noexcept override { ++cancelCalls; }
};

QVariantMap firstUser(const WindowsUsersController& controller)
{
    const auto values = controller.users();
    expect(!values.empty(), "user list empty");
    return values.front().toMap();
}

void defaultRuntimeIsUnavailableAndSafe()
{
    WindowsUsersController controller;
    expect(controller.reload(), "default reload rejected");
    expect(!controller.capabilityAvailable() && !controller.administrator(), "default runtime exposed authority");
    expect(controller.users().empty(), "default runtime returned users");
    expect(controller.message().contains(QStringLiteral("недоступ")), "default runtime message not unavailable");
    expect(!controller.requestChange(QString::fromLatin1(SidA), true), "default runtime accepted mutation");
}

void listProjectionKeepsPlainTextAndRejectsFreeformSid()
{
    auto runtime = std::make_shared<FakeRuntime>();
    WindowsUsersController controller(runtime);
    expect(controller.reload(), "reload failed");
    const auto first = firstUser(controller);
    expect(first.value(QStringLiteral("displayName")).toString() == QStringLiteral("<b>Alice</b>"),
           "display name was interpreted or rewritten instead of plain text data");
    expect(first.value(QStringLiteral("sid")).toString() == QString::fromLatin1(SidA), "SID projection changed");
    expect(first.value(QStringLiteral("allowed")).toBool(), "allowed flag lost");
    expect(first.value(QStringLiteral("canRemove")).toBool() && !first.value(QStringLiteral("canAllow")).toBool(),
           "allowed user action flags wrong");
    expect(!controller.requestChange(QStringLiteral("S-1-5-32-544"), true), "freeform/group SID accepted");
    expect(runtime->applyCalls == 0U && controller.message().contains(QStringLiteral("доступного списка Windows")),
           "freeform SID reached runtime or lacked guidance");
}

void administratorGateHidesMutationAuthority()
{
    auto runtime = std::make_shared<FakeRuntime>();
    runtime->listResult.administrator = false;
    WindowsUsersController controller(runtime);
    expect(controller.reload(), "reload failed");
    expect(controller.capabilityAvailable() && !controller.administrator(), "admin state not projected");
    expect(!controller.users().empty(), "admin-denied view should still project list for read-only display");
    expect(!controller.requestChange(QString::fromLatin1(SidB), true), "non-admin mutation request accepted");
    expect(runtime->applyCalls == 0U && controller.message().contains(QStringLiteral("администратор")),
           "non-admin path wrote or missed admin guidance");
}

void explicitConfirmationAndCancelFenceRuntimeApply()
{
    auto runtime = std::make_shared<FakeRuntime>();
    WindowsUsersController controller(runtime);
    expect(controller.reload(), "reload failed");
    expect(controller.requestChange(QString::fromLatin1(SidB), true), "valid allow request rejected");
    const auto token = controller.confirmationToken();
    expect(controller.pendingConfirmation() && controller.pendingSid() == QString::fromLatin1(SidB) && controller.pendingAllow(),
           "pending confirmation state not set");
    expect(!controller.confirm(QStringLiteral("stale-token")), "stale token confirmed mutation");
    expect(runtime->applyCalls == 0U, "stale token reached runtime");
    expect(controller.cancel(), "cancel pending rejected");
    expect(!controller.pendingConfirmation() && runtime->cancelCalls == 1U, "cancel did not clear pending or notify runtime");

    expect(controller.requestChange(QString::fromLatin1(SidB), true), "second valid request rejected");
    expect(controller.confirm(controller.confirmationToken()), "confirmed allow failed");
    expect(runtime->applyCalls == 1U && runtime->lastSid == QString::fromLatin1(SidB) && runtime->lastAllow,
           "confirmed mutation lost sid or allow flag");
    expect(!controller.pendingConfirmation() && controller.message().contains(QStringLiteral("добав")),
           "success did not clear pending or show result");
}

void concurrentGuardBlocksReentrantRuntimeActions()
{
    auto runtime = std::make_shared<FakeRuntime>();
    WindowsUsersController controller(runtime);
    runtime->reentrantController = &controller;
    expect(controller.reload(), "reload failed");
    expect(controller.requestChange(QString::fromLatin1(SidB), true), "request rejected");
    expect(controller.confirm(controller.confirmationToken()), "confirm failed");
    expect(runtime->applyCalls == 1U, "apply count wrong");
}

void machineBusyKeepsPendingAndGivesCleanupGuidance()
{
    auto runtime = std::make_shared<FakeRuntime>();
    runtime->applyResult = WindowsUsersRuntimeError::MachineBusy;
    WindowsUsersController controller(runtime);
    expect(controller.reload(), "reload failed");
    expect(controller.requestChange(QString::fromLatin1(SidA), false), "remove request rejected");
    const auto token = controller.confirmationToken();
    expect(!controller.confirm(token), "MachineBusy confirm reported success");
    expect(runtime->applyCalls == 1U && controller.pendingConfirmation(), "MachineBusy did not retain explicit retry state");
    expect(controller.message().contains(QStringLiteral("очист")) && controller.message().contains(QStringLiteral("запрещ")),
           "MachineBusy message lacks cleanup/no-takeover guidance");
    expect(controller.cancel() && !controller.pendingConfirmation(), "cancel after failed cleanup did not clear pending");
}

void commitMismatchAndNativeFailureRemainHumanRetryable()
{
    auto runtime = std::make_shared<FakeRuntime>();
    WindowsUsersController controller(runtime);
    expect(controller.reload(), "reload failed");
    runtime->applyResult = WindowsUsersRuntimeError::CommitMismatch;
    expect(controller.requestChange(QString::fromLatin1(SidB), true), "request rejected");
    expect(!controller.confirm(controller.confirmationToken()), "commit mismatch reported success");
    expect(controller.pendingConfirmation() && controller.message().contains(QStringLiteral("Повтор")),
           "commit mismatch did not retain retry guidance");
    expect(controller.cancel(), "cancel rejected");

    runtime->applyResult = WindowsUsersRuntimeError::NativeFailure;
    expect(controller.requestChange(QString::fromLatin1(SidB), true), "request rejected again");
    expect(!controller.confirm(controller.confirmationToken()), "native failure reported success");
    expect(controller.message().contains(QStringLiteral("ACL")) && controller.message().contains(QStringLiteral("Повтор")),
           "native failure did not explain ACL retry guidance");
}

} // namespace

int main(int argc, char** argv)
{
    QCoreApplication app(argc, argv);
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"default unavailable", defaultRuntimeIsUnavailableAndSafe},
        {"list plaintext", listProjectionKeepsPlainTextAndRejectsFreeformSid},
        {"admin gate", administratorGateHidesMutationAuthority},
        {"confirmation cancel", explicitConfirmationAndCancelFenceRuntimeApply},
        {"concurrent guard", concurrentGuardBlocksReentrantRuntimeActions},
        {"machine busy cleanup", machineBusyKeepsPendingAndGivesCleanupGuidance},
        {"retry guidance", commitMismatchAndNativeFailureRemainHumanRetryable},
    };
    std::size_t passed = 0U;
    for (const auto& [name, test] : tests) {
        try {
            test();
            ++passed;
            std::cout << "[PASS] " << name << '\n';
        } catch (const std::exception& ex) {
            std::cerr << "[FAIL] " << name << ": " << ex.what() << '\n';
        }
    }
    return passed == tests.size() ? 0 : 1;
}
