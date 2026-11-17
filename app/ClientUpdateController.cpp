#include "app/ClientUpdateController.h"
#include <QMetaObject>
#include <QUuid>
#include <QStringList>
#include <algorithm>
#include <stdexcept>

namespace devour::app {
namespace {
class UnavailableUpdateRuntime final : public IClientUpdateRuntime {
public:
    ClientUpdateSnapshot snapshot() const override {
        ClientUpdateSnapshot result;
        result.errorMessage = QStringLiteral("Автоматическое обновление пока недоступно. Используйте официальный способ обновления.");
        return result;
    }
    ClientUpdateSnapshot perform(ClientUpdateAction, const QString&, std::stop_token) override {
        return snapshot();
    }
};
bool knownPhase(const QString& p) {
    static const QStringList phases{QStringLiteral("UnsupportedContract"), QStringLiteral("Available"),
        QStringLiteral("Downloading"), QStringLiteral("VerifiedUnprivileged"), QStringLiteral("AwaitingConsent"),
        QStringLiteral("PrivilegedStaging"), QStringLiteral("VerifiedPrivileged"), QStringLiteral("Installing"),
        QStringLiteral("Completed"), QStringLiteral("RebootRequired"), QStringLiteral("FailedRecoverable"),
        QStringLiteral("RecoveryRequired")};
    return phases.contains(p);
}
}
ClientUpdateController::ClientUpdateController(QObject* parent)
    : ClientUpdateController(std::make_shared<UnavailableUpdateRuntime>(), parent) {}
ClientUpdateController::ClientUpdateController(std::shared_ptr<IClientUpdateRuntime> runtime, QObject* parent)
    : QObject(parent), runtime_(std::move(runtime)) {
    if (!runtime_) throw std::invalid_argument("missing update runtime");
    adopt(runtime_->snapshot());
    progressTimer_.setInterval(100);
    connect(&progressTimer_, &QTimer::timeout, this, [this] {
        if (!busy_ || snapshot_.phase != QStringLiteral("Downloading")) return;
        const auto progress = runtime_->snapshot();
        if (progress.phase == QStringLiteral("Downloading") && progress.operationId == snapshot_.operationId &&
            progress.version == snapshot_.version && progress.artifactBytes == snapshot_.artifactBytes &&
            progress.releaseVerified && progress.receivedBytes >= snapshot_.receivedBytes &&
            progress.receivedBytes <= snapshot_.artifactBytes && progress.receivedBytes != snapshot_.receivedBytes) {
            snapshot_.receivedBytes = progress.receivedBytes; emit changed();
        }
    });
}
ClientUpdateController::~ClientUpdateController() {
    worker_.request_stop();
    progressTimer_.stop();
    if (worker_.joinable()) worker_.join();
}
QString ClientUpdateController::signatureExplanation() const {
    return QStringLiteral("Релиз проверяется подписью Devour. Windows может показать предупреждение SmartScreen, поскольку у приложения пока нет платной подписи издателя. Установка требует вашего подтверждения и UAC.");
}
bool ClientUpdateController::downloadAllowed() const {
    return !busy_ && snapshot_.releaseVerified && snapshot_.phase == QStringLiteral("Available");
}
bool ClientUpdateController::installAllowed() const {
    return !busy_ && snapshot_.releaseVerified && snapshot_.installCapability &&
        snapshot_.phase == QStringLiteral("AwaitingConsent") && !snapshot_.operationId.isEmpty();
}
bool ClientUpdateController::retryAllowed() const {
    return !busy_ && snapshot_.releaseVerified && snapshot_.phase == QStringLiteral("FailedRecoverable");
}
double ClientUpdateController::progress() const {
    if (snapshot_.artifactBytes == 0) return 0;
    return std::clamp(static_cast<double>(snapshot_.receivedBytes) /
        static_cast<double>(snapshot_.artifactBytes), 0.0, 1.0);
}
void ClientUpdateController::adopt(ClientUpdateSnapshot value) {
    if (!knownPhase(value.phase) || value.artifactBytes > 200ULL * 1024 * 1024 ||
        value.receivedBytes > value.artifactBytes || value.notes.size() > 16384 ||
        value.version.size() > 64 || value.operationId.size() > 64 || value.errorMessage.size() > 1024) {
        value = {}; value.phase = QStringLiteral("RecoveryRequired");
        value.errorMessage = QStringLiteral("Получено несовместимое состояние обновления.");
    }
    snapshot_ = std::move(value); ++revision_; emit changed();
}
bool ClientUpdateController::refresh() {
    if (busy_) return false;
    adopt(runtime_->snapshot()); return true;
}
bool ClientUpdateController::download() {
    if (!downloadAllowed()) return false;
    snapshot_.operationId = QUuid::createUuid().toString(QUuid::WithoutBraces);
    return submit(ClientUpdateAction::Download);
}
bool ClientUpdateController::confirmInstall(const bool consent, const QString& expectedToken) {
    if (!consent || expectedToken != consentToken() || !installAllowed()) return false;
    return submit(ClientUpdateAction::Install);
}
bool ClientUpdateController::retry() {
    if (!retryAllowed() || snapshot_.operationId.isEmpty()) return false;
    // Retry does not repeat install consent or launch the privileged verifier.
    return submit(ClientUpdateAction::Retry);
}
bool ClientUpdateController::cancel() {
    if (!busy_) return false;
    worker_.request_stop(); return true;
}
bool ClientUpdateController::submit(const ClientUpdateAction action) {
    if (busy_) return false;
    if (worker_.joinable()) worker_.join();
    busy_ = true; const auto sequence = ++request_; const auto operation = snapshot_.operationId;
    snapshot_.phase = action == ClientUpdateAction::Install ? QStringLiteral("PrivilegedStaging") : QStringLiteral("Downloading");
    ++revision_; emit changed();
    if (action != ClientUpdateAction::Install) progressTimer_.start();
    auto runtime = runtime_;
    worker_ = std::jthread([this, runtime = std::move(runtime), sequence, action, operation](std::stop_token stop) {
        ClientUpdateSnapshot result;
        try { result = runtime->perform(action, operation, stop); }
        catch (...) { result.phase = QStringLiteral("FailedRecoverable"); result.operationId = operation;
            result.errorMessage = QStringLiteral("Не удалось завершить обновление. Повторите попытку."); }
        QMetaObject::invokeMethod(this, [this, sequence, operation, action, result = std::move(result)]() mutable {
            if (sequence != request_) return;
            busy_ = false;
            progressTimer_.stop();
            if (result.operationId != operation ||
                (action != ClientUpdateAction::Install && (result.phase == QStringLiteral("Installing") ||
                    result.phase == QStringLiteral("Completed") || result.phase == QStringLiteral("RebootRequired")))) {
                result = {}; result.phase = QStringLiteral("RecoveryRequired");
                result.errorMessage = QStringLiteral("Нарушена последовательность подтверждения обновления.");
            }
            adopt(std::move(result));
        }, Qt::QueuedConnection);
    });
    return true;
}
} // namespace devour::app
