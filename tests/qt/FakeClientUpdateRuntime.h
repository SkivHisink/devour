#pragma once
#include "app/ClientUpdateController.h"
#include <atomic>
#include <chrono>
#include <mutex>
#include <thread>

// Test-only effects. Never launches UAC, MSI, processes or network requests.
class FakeClientUpdateRuntime final : public devour::app::IClientUpdateRuntime {
public:
    enum class Result { Success, UacCancelled, Failed, InvalidCompletion, WaitForCancel };
    std::atomic<int> downloads{0}, installs{0}, retries{0};
    std::atomic<Result> result{Result::Success};
    devour::app::ClientUpdateSnapshot snapshot() const override {
        std::lock_guard lock(mutex_); return value_;
    }
    void seed(QString phase, bool verified = true, bool enabled = true) {
        std::lock_guard lock(mutex_);
        value_ = {};
        value_.phase = std::move(phase); value_.version = QStringLiteral("0.3.48");
        value_.notes = QStringLiteral("<img src='https://example.invalid/a'>Что нового & изменения");
        value_.artifactBytes = 100; value_.releaseVerified = verified; value_.installCapability = enabled;
        value_.operationId = QStringLiteral("11111111-1111-4111-8111-111111111111");
    }
    devour::app::ClientUpdateSnapshot perform(devour::app::ClientUpdateAction action,
        const QString& operation, std::stop_token stop) override {
        using A = devour::app::ClientUpdateAction;
        if (action == A::Download) ++downloads;
        else if (action == A::Install) ++installs;
        else ++retries;
        auto value = snapshot(); value.operationId = operation;
        if (result == Result::WaitForCancel) {
            value.phase = QStringLiteral("Downloading"); value.receivedBytes = value.artifactBytes / 2;
            { std::lock_guard lock(mutex_); value_ = value; }
            while (!stop.stop_requested()) std::this_thread::sleep_for(std::chrono::milliseconds(2));
            value.phase = QStringLiteral("FailedRecoverable"); value.errorMessage = QStringLiteral("Загрузка отменена");
        } else if (result == Result::Failed) {
            value.phase = QStringLiteral("FailedRecoverable"); value.errorMessage = QStringLiteral("Ошибка загрузки");
        } else if (result == Result::UacCancelled) {
            value.phase = QStringLiteral("AwaitingConsent"); value.errorMessage = QStringLiteral("Запрос UAC отменён");
        } else {
            value.phase = action == A::Install || result == Result::InvalidCompletion
                ? QStringLiteral("Completed") : QStringLiteral("AwaitingConsent");
            value.receivedBytes = value.artifactBytes;
        }
        { std::lock_guard lock(mutex_); value_ = value; }
        return value;
    }
private:
    mutable std::mutex mutex_;
    devour::app::ClientUpdateSnapshot value_;
};
