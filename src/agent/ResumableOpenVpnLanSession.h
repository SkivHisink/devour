#pragma once

#include "agent/OpenVpnLanContract.h"
#include "agent/ProtectionState.h"
#include <memory>
#include <mutex>
#include <optional>

namespace devour::agent {
// The authenticated service owns this volatile copy. It is never serialized;
// process restart requires the owner to restore LAN credentials explicitly.
class ResumableOpenVpnLanSession final : public IOpenVpnLanSession {
public:
    explicit ResumableOpenVpnLanSession(std::shared_ptr<IOpenVpnLanSession> inner);
    [[nodiscard]] OpenVpnLanStatus connect(OpenVpnLanConnectRequest, std::string) override;
    [[nodiscard]] OpenVpnLanStatus disconnect(std::string) override;
    [[nodiscard]] OpenVpnLanStatus status() override;
    [[nodiscard]] OpenVpnLanStatus releaseProtection(std::string) override;
    [[nodiscard]] bool acknowledge(std::string_view) noexcept override;
    void abandon(std::string_view) noexcept override;
    [[nodiscard]] OpenVpnLanStatus stopForPause(std::string key);
    [[nodiscard]] OpenVpnLanStatus resumeForPause(std::string key);
    [[nodiscard]] protection::Digest32 resumeProof() const noexcept;
    void forgetResume() noexcept;
private:
    [[nodiscard]] static OpenVpnLanConnectRequest clone(const OpenVpnLanConnectRequest&);
    std::shared_ptr<IOpenVpnLanSession> inner_;
    mutable std::mutex mutex_;
    std::optional<OpenVpnLanConnectRequest> resume_;
    protection::Digest32 proof_{};
};
} // namespace devour::agent
