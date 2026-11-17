#include "tests/qt/FakeClientUpdateRuntime.h"
#include <QCoreApplication>
#include <QEventLoop>
#include <iostream>
#include <stdexcept>

namespace {
void expect(bool ok, const char* message) { if (!ok) throw std::runtime_error(message); }
void settle(devour::app::ClientUpdateController& c) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (c.busy() && std::chrono::steady_clock::now() < deadline) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    expect(!c.busy(), "bounded fake worker completion");
}
}
int main(int argc, char** argv) {
    QCoreApplication app(argc, argv);
    try {
        using C = devour::app::ClientUpdateController;
        C production;
        expect(production.phase() == "UnsupportedContract" && !production.productionInstallSupported(), "production fixture keys must never install");
        expect(!production.download() && !production.confirmInstall(true, production.consentToken()), "v1/hint cannot authorize effects");
        auto runtime = std::make_shared<FakeClientUpdateRuntime>(); runtime->seed("Available"); C c(runtime);
        expect(!c.confirmInstall(true, c.consentToken()), "download required before install");
        expect(c.download(), "explicit download admitted"); expect(!c.download(), "no overlapping worker"); settle(c);
        expect(c.phase() == "AwaitingConsent" && runtime->installs == 0 && runtime->downloads == 1, "download never silently installs");
        expect(!c.confirmInstall(false, c.consentToken()) && !c.confirmInstall(true, "stale"), "explicit fresh consent required");
        runtime->result = FakeClientUpdateRuntime::Result::UacCancelled;
        expect(c.confirmInstall(true, c.consentToken()), "fresh consent admitted"); settle(c);
        expect(c.phase() == "AwaitingConsent" && runtime->installs == 1, "UAC cancellation retains awaiting consent");
        runtime->seed("FailedRecoverable"); runtime->result = FakeClientUpdateRuntime::Result::Success; c.refresh();
        expect(c.retry(), "retry admitted"); settle(c);
        expect(runtime->installs == 1 && runtime->retries == 1 && c.phase() == "AwaitingConsent", "retry cannot reuse install consent");
        runtime->seed("Available"); runtime->result = FakeClientUpdateRuntime::Result::InvalidCompletion; c.refresh();
        expect(c.download(), "invalid runtime fixture starts"); settle(c);
        expect(c.phase() == "RecoveryRequired", "download completion cannot skip consent boundary");
        runtime->seed("Available"); runtime->result = FakeClientUpdateRuntime::Result::WaitForCancel; c.refresh();
        expect(c.download(), "cooperative progress fixture starts");
        const auto progressDeadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        while (c.progress() < 0.5 && std::chrono::steady_clock::now() < progressDeadline) {
            QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        expect(c.busy() && c.progress() == 0.5 && !c.installAllowed(), "bound progress does not authorize install");
        expect(c.cancel(), "cooperative cancel"); settle(c);
        expect(c.phase() == "FailedRecoverable" && runtime->installs == 1, "cancel causes no install");
        runtime->seed("Available", false); c.refresh(); expect(!c.downloadAllowed(), "unsigned availability rejected");
        runtime->seed("AwaitingConsent", true, false); c.refresh(); expect(!c.installAllowed(), "missing privileged capability fails closed");
        expect(c.signatureExplanation().contains("SmartScreen") && c.signatureExplanation().contains("UAC"), "publisher trust explanation");
        std::cout << "client update controller fake runtime PASS\n"; return 0;
    } catch (const std::exception& e) { std::cerr << e.what() << '\n'; return 1; }
}
