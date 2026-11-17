#pragma once

#include "client_runtime/ClientKeyPool.h"
#include "client/SelfHostedInstall.h"
#include <QThread>
#include <QUrl>
#include <chrono>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <unordered_map>
#include <utility>

namespace devour::app {
class KeyPoolController;
class SelfHostedInstallerController;
struct KeyPoolStorageLoad {
    std::optional<client::SelfHostedKeyCatalog> catalog;
    bool missing{false};
    bool rejected{false};
};

using KeyPoolMutation = std::function<bool(client::SelfHostedKeyCatalog&)>;

struct KeyPoolControllerOptions {
    std::function<KeyPoolStorageLoad()> load;
    std::function<KeyPoolStorageLoad(const KeyPoolMutation&)> mutate;
    std::function<std::unique_ptr<agent::ILocalAgentClient>()> clientFactory;
    std::function<std::unique_ptr<client::ISelfHostedInstallRemote>()> installerRemoteFactory;
    std::filesystem::path ownLocalNetworkStorageRoot;
    std::optional<client::OwnLocalNetworkOptions> ownLocalNetworkOptions;
    std::function<bool(const std::function<void()>&)> ownLocalNetworkStorageMutationAdmission;
    // Android has native engines, but no independent local-source activation
    // store yet. Imports remain available through its encrypted catalog.
    bool wireGuardPoolConnectionsAvailable{true};
};

} // namespace devour::app

namespace devour::client_runtime {
// The existing saved-key backend, with QR/image and installer presentation left
// in the GUI facade. Storage and agent effects retain their protected ports.
struct RuntimePoolStageObservation {
    quint64 sequence{};
    QString keyId;
    bool pending{};
    bool succeeded{};
    bool superseded{};
    QString reason;
};
class RuntimeKeyPool : public app::ClientKeyPool {
    Q_OBJECT
public:
    explicit RuntimeKeyPool(app::KeyPoolControllerOptions options = {}, QObject* parent = nullptr);
    ~RuntimeKeyPool() override;
    [[nodiscard]] RuntimePoolStageObservation stageObservation() const { return stageObservation_; }
    using StageAdmission=std::function<bool(const std::function<void()>&)>;
    // New owner composition supplies one operation/Stop epoch fence. The GUI
    // leaves it unset and preserves the existing staging behavior.
    void setRuntimeStageAdmission(StageAdmission admission) { runtimeStageAdmission_=std::move(admission); }
    [[nodiscard]] QVariantList keys() const;
    [[nodiscard]] bool busy() const noexcept { return busy_; }
    [[nodiscard]] bool available() const noexcept { return ready_; }
    [[nodiscard]] QString error() const { return error_; }
    [[nodiscard]] QString serverIdForKey(const QString& keyId) const;
    [[nodiscard]] QString protocolForKey(const QString& keyId) const;
    [[nodiscard]] std::optional<client::SelfHostedKeyMetadata> metadataForKey(const QString& keyId) const;
    [[nodiscard]] client::OwnLocalNetworkOptions localNetworkOptions() const;
    // Returns false on durable-storage/admission failure; changed is false
    // when an authenticated refresh has exactly the already-persisted roster.
    bool updateLocalNetworkRoutes(const QString& keyId,const QString& serverId,
        const QStringList& addresses,qint64 expiresAt,bool& changed);
    // connectionActive blocks every catalog edit (a stage, stop or reset owns
    // the source). An established tunnel only blocks removals: adding or
    // renaming saved keys never changes the keys already sealed to the agent.
    void setConnectionActive(bool active) noexcept { connectionActive_ = active; }
    void setTunnelUp(bool up) noexcept { tunnelUp_ = up; }
    bool importKey(const QString& text, const QString& serverId = {}, const QString& label = {});
    bool importWireGuardKey(const QString& configuration,const QString& metadataJson,
        const QString& serverId={},const QString& label={});
    bool importFile(const QUrl& file, const QString& serverId = {}, const QString& label = {});
    bool renameKey(const QString& keyId, const QString& label);
    bool renameServer(const QString& serverId, const QString& label);
    bool removeKey(const QString& keyId);
    bool removeServer(const QString& serverId);
    bool clearCatalog();
    // AppController holds the disconnected/source barrier for the whole stage.
    void stageForConnection(const QString& keyId);
    void renewLocalNetworkLease(const QString& keyId,std::uint64_t manifestVersion);
    void invalidateLocalNetworkRouteLease(const QString& keyId) {localNetworkRouteLeases_.erase(keyId.toStdString());}
    void cancelInstaller() override;
    void resetInstaller() override;
private:
    friend class app::KeyPoolController;
    friend class app::SelfHostedInstallerController;
    bool mutate(const app::KeyPoolMutation& operation, bool removal = false);
    bool persistMutation(const app::KeyPoolMutation& operation);
    bool fail(const QString& code);
    void stageForConnectionImpl(const QString& keyId,std::optional<std::uint64_t> renewalVersion);
    RuntimePoolStageObservation stageObservation_;
    StageAdmission runtimeStageAdmission_;
    app::KeyPoolControllerOptions options_;
    client::SelfHostedKeyCatalog catalog_;
    QThread thread_;
    QObject* worker_{nullptr};
    bool ready_{false};
    bool busy_{false};
    bool connectionActive_{false};
    bool tunnelUp_{false};
    QString error_;
    struct LocalNetworkRouteLease {
        std::chrono::steady_clock::time_point expires;
        std::vector<std::string> members;
    };
    std::unordered_map<std::string,LocalNetworkRouteLease> localNetworkRouteLeases_;
};
} // namespace devour::client_runtime
