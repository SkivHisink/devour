#pragma once

#include "agent/ProtectionControl.h"

#include <QObject>
#include <QString>
#include <QVariant>

#include <chrono>
#include <cstdint>
#include <functional>
#include <optional>

namespace devour::app {

struct ProtectionControllerOptions {
    std::function<std::chrono::steady_clock::time_point()> steadyNow;
};

// Exact result of one generation-fenced mutation. Read-only metadata for the
// admitted console adapter; it grants no service authority.
struct ProtectionMutationOutcome {
    devour::agent::ProtectionOperation operation{devour::agent::ProtectionOperation::SetMode};
    devour::agent::ProtectionMutation mutation{};
    QString idempotencyKey;
    quint64 contextGeneration{0U};
    quint64 requestSequence{0U};
    devour::agent::ProtectionSnapshot snapshot{};
};

class ProtectionController final : public QObject {
    Q_OBJECT
    Q_PROPERTY(bool available READ available NOTIFY changed)
    // Read-only polling retains the last known presentation and command
    // eligibility. Only an actual mutation puts the controls into busy state.
    Q_PROPERTY(bool busy READ busy NOTIFY changed)
    Q_PROPERTY(bool refreshing READ refreshing NOTIFY changed)
    Q_PROPERTY(QString mode READ mode NOTIFY changed)
    Q_PROPERTY(QString phase READ phase NOTIFY changed)
    Q_PROPERTY(bool protectedObserved READ protectedObserved NOTIFY changed)
    Q_PROPERTY(int remainingPauseSeconds READ remainingPauseSeconds NOTIFY changed)
    Q_PROPERTY(bool pauseAllowed READ pauseAllowed NOTIFY changed)
    Q_PROPERTY(bool modeChangeAllowed READ modeChangeAllowed NOTIFY changed)
    Q_PROPERTY(bool disableBlockingAllowed READ disableBlockingAllowed NOTIFY changed)
    Q_PROPERTY(bool strictModeAllowed READ strictModeAllowed NOTIFY changed)
    Q_PROPERTY(bool resumeAllowed READ resumeAllowed NOTIFY changed)
    Q_PROPERTY(bool releaseAllowed READ releaseAllowed NOTIFY changed)
    Q_PROPERTY(bool reattachAllowed READ reattachAllowed NOTIFY changed)
    Q_PROPERTY(bool safeMode READ safeMode NOTIFY changed)
    Q_PROPERTY(bool recoveryRequired READ recoveryRequired NOTIFY changed)
    Q_PROPERTY(bool lanRestoreRequired READ lanRestoreRequired NOTIFY changed)
    Q_PROPERTY(bool profileExpired READ profileExpired NOTIFY changed)
    Q_PROPERTY(QString errorMessage READ errorMessage NOTIFY errorMessageChanged)
    Q_PROPERTY(QVariant generationValue READ generationValue NOTIFY changed)
    Q_PROPERTY(QString consentRevision READ consentRevision NOTIFY changed)

public:
    explicit ProtectionController(ProtectionControllerOptions options = {}, QObject* parent = nullptr);

    [[nodiscard]] bool available() const noexcept;
    [[nodiscard]] bool busy() const noexcept;
    [[nodiscard]] bool refreshing() const noexcept;
    [[nodiscard]] QString mode() const;
    [[nodiscard]] QString phase() const;
    [[nodiscard]] bool protectedObserved() const noexcept;
    [[nodiscard]] bool offlineBlockingObserved() const noexcept;
    [[nodiscard]] devour::agent::ProtectionObservation currentObservation() const noexcept
    { return hasSnapshot_ ? snapshot_.observed : devour::agent::ProtectionObservation::Unknown; }
    [[nodiscard]] int remainingPauseSeconds() const noexcept;
    [[nodiscard]] bool pauseAllowed() const noexcept;
    [[nodiscard]] bool modeChangeAllowed() const noexcept;
    [[nodiscard]] bool disableBlockingAllowed() const noexcept;
    [[nodiscard]] bool strictModeAllowed() const noexcept;
    [[nodiscard]] bool resumeAllowed() const noexcept;
    [[nodiscard]] bool releaseAllowed() const noexcept;
    [[nodiscard]] bool reattachAllowed() const noexcept;
    [[nodiscard]] bool safeMode() const noexcept;
    [[nodiscard]] bool recoveryRequired() const noexcept;
    [[nodiscard]] bool lanRestoreRequired() const noexcept;
    [[nodiscard]] bool profileExpired() const noexcept;
    [[nodiscard]] QString errorMessage() const;
    void retranslate();
    [[nodiscard]] QVariant generationValue() const;
    [[nodiscard]] QString consentRevision() const { return QString::number(consentRevision_); }
    [[nodiscard]] std::optional<ProtectionMutationOutcome> lastMutationOutcome() const
    { return lastMutationOutcome_; }

    void setContext(quint64 contextGeneration, bool connectAllowed, bool pauseAllowed, bool strictAllowed);
    bool applyStatus(devour::agent::ProtectionSnapshot snapshot, quint64 contextGeneration, quint64 requestSequence);
    // Authenticated explicit Stop supersedes replies from older polls and
    // mutations without sending another service operation.
    [[nodiscard]] bool adoptExplicitOwnerRelease(devour::agent::ProtectionSnapshot snapshot, quint64 contextGeneration);
    void statusReplyFailed(quint64 contextGeneration, quint64 requestSequence);
    // Linux can expose the recovery action without claiming an observed
    // protection state from an unavailable VPN service.
    void setExternalRecoveryRequired(bool required);

    Q_INVOKABLE bool refreshStatus();
    Q_INVOKABLE bool requestMode(bool strict);
    Q_INVOKABLE bool requestProtectionMode(const QString& mode);
    Q_INVOKABLE bool requestPause(int seconds, bool explicitConsent);
    Q_INVOKABLE bool requestResume();
    Q_INVOKABLE bool requestRelease();
    Q_INVOKABLE bool requestReattach();
    Q_INVOKABLE bool retryLastMutation();

signals:
    void changed();
    void errorMessageChanged();
    void statusRequested(quint64 contextGeneration, quint64 requestSequence);
    void mutationRequested(devour::agent::ProtectionOperation operation,
        devour::agent::ProtectionMutation mutation,
        QString idempotencyKey,
        quint64 contextGeneration,
        quint64 requestSequence);

private:
    enum class Outstanding { None, Status, Mutation };
    struct LastMutation {
        devour::agent::ProtectionOperation operation{devour::agent::ProtectionOperation::SetMode};
        devour::agent::ProtectionMutation mutation{};
        QString idempotencyKey;
        quint64 contextGeneration{0U};
        bool noBlockingGenerationRetryUsed{false};
    };

    [[nodiscard]] std::chrono::steady_clock::time_point steadyNow() const noexcept;
    [[nodiscard]] bool fresh() const noexcept;
    [[nodiscard]] bool currentGeneration() const noexcept;
    [[nodiscard]] QString nextIdempotencyKey() const;
    [[nodiscard]] bool startMutation(devour::agent::ProtectionOperation operation,
        devour::agent::ProtectionMutation mutation,
        std::optional<QString> existingKey = std::nullopt,
        bool noBlockingGenerationRetryUsed = false);
    void clearOutstanding() noexcept;

    ProtectionControllerOptions options_;
    quint64 contextGeneration_{0U};
    bool connectAllowed_{false};
    bool pausePolicyAllowed_{false};
    bool strictPolicyAllowed_{false};
    bool externalRecoveryRequired_{false};
    devour::agent::ProtectionSnapshot snapshot_{};
    bool hasSnapshot_{false};
    bool statusRefreshFailed_{false};
    std::chrono::steady_clock::time_point snapshotReceivedAt_{};
    quint64 sequence_{0U};
    quint64 consentRevision_{1U};
    quint64 lastAppliedSequence_{0U};
    quint64 outstandingSequence_{0U};
    Outstanding outstanding_{Outstanding::None};
    std::optional<LastMutation> lastMutation_;
    std::optional<ProtectionMutationOutcome> lastMutationOutcome_;
};

} // namespace devour::app

Q_DECLARE_METATYPE(devour::agent::ProtectionOperation)
Q_DECLARE_METATYPE(devour::agent::ProtectionMutation)
