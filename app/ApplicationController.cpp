#include "app/ApplicationController.h"
#include "client_runtime/RuntimePresentationView.h"
#include "app/ClientAccounts.h"
#include "app/KeyPoolController.h"
#include "app/CityNames.h"
#include "agent/ProtocolDescriptor.h"
#include "agent/mobile/MobileVpnAgent.h"
#include "client/AccessKey.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QFile>
#include <QHash>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLocale>
#include <QVariantMap>

#include <algorithm>
#include <limits>
#include <ranges>
#include <unordered_set>

#if defined(__ANDROID__)
#include <QJniObject>
#include <QJniEnvironment>
#endif
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <shellapi.h>
#endif

namespace devour::app {

void ApplicationController::setKeyPool(KeyPoolController* pool)
{
    ClientOrchestrator::setKeyPool(pool);
}

QString ApplicationController::selectedPoolServerLabel() const
{
    return RuntimePresentationView(*this).selectedPoolServerLabel();
}

void ApplicationController::retranslate()
{
    ++translationRevision_;
    emit translationChanged();
    emit presentationChanged();
    emit unavailableProtocolMessagesChanged();
    emit homeActionTextChanged();
    emit clientAccountsChanged();
    if (clientDevices_) clientDevices_->retranslate();
    if (localNetworks_) localNetworks_->retranslate();
    if (protectionController_) protectionController_->retranslate();
}

void ApplicationController::openInstalledApps()
{
#ifdef _WIN32
    ShellExecuteW(nullptr, L"open", L"ms-settings:appsfeatures", nullptr, nullptr, SW_SHOWNORMAL);
#endif
}

QString ApplicationController::activeRouteSummary() const
{
    return RuntimePresentationView(*this).activeRouteSummary();
}

QString ApplicationController::protocolDisplayName(const std::string& protocol)
{
    return RuntimePresentationView::protocolDisplayName(protocol);
}

QString ApplicationController::entryDisplayName(const std::string& entryCode) const
{
    return RuntimePresentationView(*this).entryDisplayName(entryCode);
}

QString ApplicationController::routeLabel(const failover::Candidate& candidate) const
{
    return RuntimePresentationView(*this).routeLabel(candidate);
}

QString ApplicationController::activeProtocolName() const
{
    return RuntimePresentationView(*this).activeProtocolName();
}

QString ApplicationController::standbyRouteSummary() const
{
    return RuntimePresentationView(*this).standbyRouteSummary();
}

QString ApplicationController::connectionProgress() const
{
    return RuntimePresentationView(*this).connectionProgress();
}

QVariantList ApplicationController::tunnelPaths() const
{
    return RuntimePresentationView(*this).tunnelPaths();
}

void ApplicationController::backgroundApplication()
{
#if defined(__ANDROID__)
    const auto context = QNativeInterface::QAndroidApplication::context();
    if (context.isValid()) {
        context.callMethod<jboolean>("moveTaskToBack", static_cast<jboolean>(JNI_TRUE));
        QJniEnvironment environment;
        (void)environment.checkAndClearExceptions(QJniEnvironment::OutputMode::Silent);
    }
#endif
}

QString ApplicationController::startUnavailableReason() const
{
    return RuntimePresentationView(*this).startUnavailableReason();
}

QString ApplicationController::protectionRecoveryMessage() const
{
    return RuntimePresentationView(*this).protectionRecoveryMessage();
}

QString ApplicationController::homeActionError() const
{
    return RuntimePresentationView(*this).homeActionError();
}

QVariantList ApplicationController::entryServers() const
{
    return RuntimePresentationView(*this).entryServers();
}

QString ApplicationController::temporaryExitRegion() const
{
    return RuntimePresentationView(*this).temporaryExitRegion();
}

QVariantMap ApplicationController::subscription() const
{
    return RuntimePresentationView(*this).subscription();
}

QVariantMap ApplicationController::exits() const
{
    return RuntimePresentationView(*this).exits();
}

QStringList ApplicationController::unavailableProtocolMessages() const
{
    return RuntimePresentationView(*this).unavailableProtocolMessages();
}

QString ApplicationController::serviceDisconnectError() const
{
    return RuntimePresentationView(*this).serviceDisconnectError();
}

QString ApplicationController::accessKeyInputGuidance(const QString& text)
{
    return RuntimePresentationView::accessKeyInputGuidance(text);
}

QVariantList ApplicationController::clientAccounts() const
{
    return RuntimePresentationView(*this).clientAccounts();
}

QString ApplicationController::countryName(const QString& code, const bool translated)
{
    return RuntimePresentationView::countryName(code, translated);
}

QString ApplicationController::flagSource(const QString& code)
{
    return RuntimePresentationView::flagSource(code);
}

} // namespace devour::app
