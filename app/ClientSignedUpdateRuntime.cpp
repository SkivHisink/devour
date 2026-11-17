#include "app/ClientSignedUpdateRuntime.h"
#include "client/UpdateAuthorizationRecordCodec.h"
#include <utility>
namespace devour::app {
ClientSignedUpdateRuntime::ClientSignedUpdateRuntime(std::string document, client::UpdateReleaseTrustPolicy policy,
    std::shared_ptr<const profile::IWallClock> clock, ClientSignedUpdateEffects effects,bool capability)
    :document_(std::move(document)),clock_(std::move(clock)),policy_(std::move(policy)),effects_(std::move(effects)) {
    if (!clock_) return;
    client::UpdateReleaseTrustService trust(policy_,*clock_);const auto accepted=trust.accept(document_);
    if (!accepted.accepted()) {value_.errorMessage=QStringLiteral("Обновление пока недоступно или не прошло проверку подписи.");return;}
    release_=accepted.manifest;value_.phase=QStringLiteral("Available");value_.releaseVerified=true;
    value_.installCapability=capability && effects_.prepareAuthenticated && effects_.launchFixedVerifier;
    value_.version=QString::fromStdString(release_->version);value_.notes=QString::fromStdString(release_->notes.ru);
    value_.artifactBytes=release_->artifact.size;
}
ClientUpdateSnapshot ClientSignedUpdateRuntime::snapshot()const {std::lock_guard lock(mutex_);return value_;}
ClientUpdateSnapshot ClientSignedUpdateRuntime::publish(ClientUpdateSnapshot value) {std::lock_guard lock(mutex_);value_=value;return value;}
ClientUpdateSnapshot ClientSignedUpdateRuntime::perform(ClientUpdateAction action,const QString& operation,std::stop_token stop) {
    auto value=snapshot();
    if (!release_ || !clock_ || !client::isValidUpdateOperationId(operation.toStdString()))return value;
    client::UpdateReleaseTrustService trust(policy_,*clock_);
    const auto accepted=trust.accept(document_);
    if(!accepted.accepted() || accepted.manifest->canonicalUnsignedSha256!=release_->canonicalUnsignedSha256) {
        value.phase=QStringLiteral("RecoveryRequired");value.releaseVerified=false;value.operationId=operation;
        value.errorMessage=QStringLiteral("Срок или подпись релиза больше не допускает обновление.");return publish(value);
    }
    if(action==ClientUpdateAction::Install) {
        if(value.phase!=QStringLiteral("AwaitingConsent") || value.operationId!=operation || !value.installCapability || artifact_.isEmpty())return value;
        if(stop.stop_requested())return value;
        const auto prepared=effects_.prepareAuthenticated({operation.toStdString(),document_,artifact_.toStdString()});
        if(!prepared.prepared || prepared.error!=agent::LocalAgentError::None || prepared.operationId!=operation.toStdString()) {
            value.phase=QStringLiteral("RecoveryRequired");value.errorMessage=QStringLiteral("Служба не разрешила подготовку обновления. Проверьте подключение и состояние защиты.");return publish(value);
        }
        // Fresh explicit controller consent is required for every Install;
        // Retry and Download never reach this fixed elevated effect.
        const auto result=effects_.launchFixedVerifier(operation.toStdString());
        if(result==agent::WindowsUpdateLaunchResult::UacCancelled) {value.phase=QStringLiteral("AwaitingConsent");value.errorMessage=QStringLiteral("Запрос UAC отменён. Для установки нужно новое подтверждение.");}
        else if(result==agent::WindowsUpdateLaunchResult::Completed) {value.phase=QStringLiteral("Completed");value.errorMessage.clear();}
        else if(result==agent::WindowsUpdateLaunchResult::RebootRequired) {value.phase=QStringLiteral("RebootRequired");value.errorMessage=QStringLiteral("Установка завершена. Перезагрузите Windows, когда будет удобно.");}
        else {value.phase=QStringLiteral("RecoveryRequired");value.errorMessage=QStringLiteral("Установка требует проверки состояния. Автоматического повторного запуска нет.");}
        return publish(value);
    }
    if(!effects_.download || (action==ClientUpdateAction::Download && value.phase!=QStringLiteral("Available")) ||
       (action==ClientUpdateAction::Retry && (value.phase!=QStringLiteral("FailedRecoverable") || value.operationId!=operation)))return value;
    value.operationId=operation;value.phase=QStringLiteral("Downloading");value.receivedBytes=0;publish(value);
    const auto artifact=effects_.download(*release_,stop,[&](quint64 bytes){if(bytes<=value.artifactBytes){value.receivedBytes=bytes;publish(value);}});
    if(stop.stop_requested() || artifact.isEmpty()) {value.phase=QStringLiteral("FailedRecoverable");value.errorMessage=QStringLiteral("Загрузка не завершена. Можно повторить попытку.");return publish(value);}
    artifact_=artifact;value.receivedBytes=value.artifactBytes;value.phase=QStringLiteral("AwaitingConsent");value.errorMessage.clear();return publish(value);
}
}
