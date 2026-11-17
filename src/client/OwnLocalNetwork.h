#pragma once

#include "agent/LocalAgentContract.h"
#include "client/ClientApi.h"
#include "client/SelfHostedKeyCatalog.h"

#include <filesystem>
#include <functional>
#include <memory>
#include <stop_token>

namespace devour::client {

// A source binding is supplied by the selected, staged own WG candidate. It
// is never constructed from a URL or an invitation and never owns operator data.
struct OwnLocalNetworkBinding {
    SelfHostedLocalNetworkMetadata metadata;
    agent::LocalAgentSessionSelection selection;
    std::string label;
    [[nodiscard]] bool operator==(const OwnLocalNetworkBinding&) const noexcept = default;
};

struct OwnLocalNetworkIdentity {
    DevicePublicKey publicKey{};
    profile::SecretBytes privateKey;
    std::string deviceId;
};

struct OwnLocalNetworkIdentityLoad {
    std::optional<OwnLocalNetworkIdentity> identity;
    bool missing{false};
};

struct OwnLocalNetworkHttpRequest {
    std::string method;
    std::string path;
    std::string body;
    std::string proof;
    std::string token;
    std::string idempotencyKey;
};
struct OwnLocalNetworkHttpReply {
    unsigned status{0U};
    std::string body;
};

struct OwnLocalNetworkOptions {
    std::filesystem::path storageRoot;
    std::function<std::unique_ptr<agent::ILocalAgentClient>()> agentFactory;
    // Offline tests can inject protected storage and the last transport hop.
    // Production has no fallback transport, resolver, proxy or redirect path.
    std::function<OwnLocalNetworkIdentityLoad(const OwnLocalNetworkBinding&)> load;
    std::function<bool(const OwnLocalNetworkBinding&, const OwnLocalNetworkIdentity&)> save;
    std::function<bool(const OwnLocalNetworkBinding&, const agent::LocalAgentTunnelRoute&)> routeProof;
    std::function<OwnLocalNetworkHttpReply(const OwnLocalNetworkBinding&,
        const agent::LocalAgentTunnelRoute&, const OwnLocalNetworkHttpRequest&, std::stop_token)> send;
    std::function<std::int64_t()> now;
    // Execute storage mutations synchronously under runtime writer authority.
    // An unset callback preserves the existing in-process composition.
    std::function<bool(const std::function<void()>&)> storageMutationAdmission;
};

enum class OwnLocalNetworkStorageError { None, WriteAdmissionDenied };

struct OwnLocalNetworkResult {
    ClientApiResult<LocalNetworks> snapshot;
    std::string deviceId;
    std::vector<std::string> memberAddresses;
    std::int64_t rosterExpiresAt{0};
    OwnLocalNetworkStorageError storageError{OwnLocalNetworkStorageError::None};
};

// Serial worker-only client. Tokens stay in memory. The fresh signing key is
// saved before first enrollment and is retained on every network/error path.
class OwnLocalNetworkClient final {
public:
    OwnLocalNetworkClient(OwnLocalNetworkBinding binding, OwnLocalNetworkOptions options);
    [[nodiscard]] OwnLocalNetworkResult execute(LocalNetworkCommand command,
        std::stop_token stop = {}) noexcept;
private:
    [[nodiscard]] OwnLocalNetworkHttpReply request(OwnLocalNetworkHttpRequest request,
        std::stop_token stop);
    [[nodiscard]] bool enroll(std::stop_token stop);
    [[nodiscard]] bool runStorageMutation(const std::function<void()>& mutation);
    [[nodiscard]] bool saveStorageIdentity(const OwnLocalNetworkIdentity& identity);
    OwnLocalNetworkBinding binding_;
    OwnLocalNetworkOptions options_;
    std::optional<OwnLocalNetworkIdentity> identity_;
    profile::SecretBytes token_;
    std::int64_t tokenExpiresAt_{0};
    std::int64_t serverTokenExpiresAt_{0};
    std::shared_ptr<void> storageLock_;
    OwnLocalNetworkStorageError storageError_{OwnLocalNetworkStorageError::None};
};

} // namespace devour::client
