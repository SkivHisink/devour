#pragma once
#include "client_runtime/ClientOrchestrator.h"
#include <QCoreApplication>
namespace devour::app {
// Borrowed pure presentation; no constructor starts a runtime or opens storage.
class RuntimePresentationView final {
    Q_DECLARE_TR_FUNCTIONS(devour::app::ApplicationController)
public:
    explicit RuntimePresentationView(const ClientOrchestrator& runtime):runtime_(runtime) {}
    QString selectedPoolServerLabel() const;
    QString activeRouteSummary() const;
    static QString protocolDisplayName(const std::string& protocol);
    QString entryDisplayName(const std::string& entryCode) const;
    QString routeLabel(const failover::Candidate& candidate) const;
    QString activeProtocolName() const;
    QString standbyRouteSummary() const;
    QString connectionProgress() const;
    QVariantList tunnelPaths() const;
    QString startUnavailableReason() const;
    QString protectionRecoveryMessage() const;
    QString homeActionError() const;
    QVariantList entryServers() const;
    QString temporaryExitRegion() const;
    QVariantMap subscription() const;
    QVariantMap exits() const;
    QStringList unavailableProtocolMessages() const;
    QString serviceDisconnectError() const;
    QVariantList clientAccounts() const;
    static QString countryName(const QString& code, const bool translated);
    static QString accessKeyInputGuidance(const QString& text);
    QVariantList accountPresentationTitles() const;
    static QString flagSource(const QString& code);
private:
    const ClientOrchestrator& runtime_;
};
}
