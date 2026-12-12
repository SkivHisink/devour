#pragma once

#include <QHash>
#include <QJsonArray>
#include <QJsonObject>
#include <QNetworkAccessManager>
#include <QObject>
#include <QVariantList>
#include <QVariantMap>

namespace devour::app {

class ModPanelSession;

class ModManager final : public QObject {
    Q_OBJECT
    Q_PROPERTY(QVariantList installed READ installed NOTIFY changed)
    Q_PROPERTY(QVariantMap panel READ panel NOTIFY panelChanged)
    Q_PROPERTY(bool busy READ busy NOTIFY changed)
    Q_PROPERTY(QString error READ error NOTIFY changed)
    Q_PROPERTY(QString mcpProvider READ mcpProvider NOTIFY changed)
    Q_PROPERTY(bool agentAvailable READ agentAvailable NOTIFY changed)
public:
    ModManager(QString storagePath, bool agentAvailable, QNetworkAccessManager* testNetwork = nullptr);
    ~ModManager() override;

    [[nodiscard]] QVariantList installed() const;
    [[nodiscard]] QVariantMap panel() const;
    [[nodiscard]] bool busy() const { return busy_; }
    [[nodiscard]] QString error() const { return error_; }
    [[nodiscard]] QString mcpProvider() const { return mcpProvider_; }
    [[nodiscard]] bool agentEnabled() const { return agentAvailable_ && !mcpProvider_.isEmpty(); }
    [[nodiscard]] bool agentAvailable() const { return agentAvailable_; }
    [[nodiscard]] QJsonArray tools() const;
    [[nodiscard]] QString operation(const QString& tool) const;
    void setAgentAvailable(bool available);

    Q_INVOKABLE void install(const QString& repositoryUrl);
    Q_INVOKABLE bool openPanel(const QString& repository);
    Q_INVOKABLE void panelEvent(const QString& repository, const QString& id, const QVariant& value);
    Q_INVOKABLE void remove(const QString& repository);
    Q_INVOKABLE void setMcpProvider(const QString& repository, bool enabled);

    static QString repositoryName(const QString& url);
    static bool validManifest(const QJsonObject& manifest);

signals:
    void changed();
    void panelChanged();
    void openCatalogRequested();

private:
    void installCompanion(const QJsonObject& record, const QJsonObject& asset);
    void finishInstall(const QJsonObject& record);
    void stopPanel(const QString& repository);
    [[nodiscard]] QString companionPath(const QString& repository, const QJsonObject& asset) const;
    bool save(const QJsonArray& mods, QString mcpProvider);
    void finish(QString error = {});

    const QString storagePath_;
    bool agentAvailable_;
    QNetworkAccessManager network_;
    QNetworkAccessManager& downloads_;
    QJsonArray mods_;
    QJsonObject preservedStoreFields_;
    QByteArray storageDigest_;
    QString error_;
    bool busy_{false};
    QString mcpProvider_;
    QHash<QString, ModPanelSession*> panelSessions_;
    QString activePanel_;
    QString panelError_;
    bool storeReadable_{true};
};

} // namespace devour::app
