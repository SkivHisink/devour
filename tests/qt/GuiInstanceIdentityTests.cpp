#include "app/GuiInstanceIdentity.h"

#include <cstdlib>
#include <iostream>

namespace {

void expect(const bool condition, const char* message)
{
    if (!condition) {
        std::cerr << "FAIL " << message << '\n';
        std::exit(EXIT_FAILURE);
    }
}

} // namespace

int main()
{
    using namespace devour::app;
    const GuiInstanceIdentity firstDomain{
        QStringLiteral("S-1-5-21-111111111-222222222-333333333-1001"), 4U};
    const auto firstName = guiInstanceServerName(firstDomain);
    expect(!firstName.isEmpty(), "SID/session produces an endpoint");
    expect(firstName == guiInstanceServerName(firstDomain),
        "same SID and session has a stable endpoint");

    auto secondSession = firstDomain;
    secondSession.sessionId = 12U;
    expect(firstName != guiInstanceServerName(secondSession),
        "same SID in another Windows session has a distinct endpoint");

    // Both domain accounts may be named alex; the account name is deliberately
    // absent from the input, so matching display names cannot merge their GUI.
    const GuiInstanceIdentity secondDomain{
        QStringLiteral("S-1-5-21-444444444-555555555-666666666-1001"), 4U};
    expect(firstName != guiInstanceServerName(secondDomain),
        "different domain SID in the same session has a distinct endpoint");
    expect(!firstName.contains(firstDomain.userSid), "endpoint omits raw SID");
    expect(firstName.size() == QStringLiteral("Devour.App.Windows.").size() + 64,
        "endpoint name has a bounded full SHA-256 digest");

    unsigned queries = 0U;
    const auto ready = guiInstanceScope([&]() -> std::optional<GuiInstanceIdentity> {
        ++queries;
        return firstDomain;
    });
    expect(queries == 1U && ready.enabled() && ready.serverName == firstName,
        "injected identity probe supplies the singleton scope");
    expect(!ready.requiresVisibleWindow(), "valid scope permits saved tray behavior");

    const auto failed = guiInstanceScope([&]() -> std::optional<GuiInstanceIdentity> {
        ++queries;
        return std::nullopt;
    });
    expect(queries == 2U && !failed.enabled() && failed.serverName.isEmpty(),
        "failed identity query disables handoff and listener scope");
    expect(failed.requiresVisibleWindow(),
        "failed identity query requires a local visible window");

    const auto missingProbe = guiInstanceScope({});
    expect(!missingProbe.enabled() && missingProbe.requiresVisibleWindow(),
        "missing probe also permits a visible launch without singleton");
    const auto missingSid = guiInstanceScope([]() -> std::optional<GuiInstanceIdentity> {
        return GuiInstanceIdentity{QString{}, 4U};
    });
    expect(!missingSid.enabled() && missingSid.requiresVisibleWindow(),
        "missing SID never creates a shared anonymous endpoint");

    std::cout << "PASS SID/session separation, stable scope, and visible identity-failure fallback\n";
    return EXIT_SUCCESS;
}
