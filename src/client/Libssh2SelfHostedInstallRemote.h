#pragma once

#include "client/SelfHostedInstall.h"

#include <QByteArray>

#include <memory>
#include <string_view>

namespace devour::client {

inline constexpr qsizetype MaximumSelfHostedInstallerReplyBytes = 32 * 1024;

struct SelfHostedSshCommandReply {
    bool completed{false};
    int exitCode{-1};
    QByteArray standardOutput;
};

// A single SSH connection. The injected seam permits offline tests without a
// listener, SSH daemon, subprocess, credentials, or changes to this computer.
class ISelfHostedInstallSshSession {
public:
    virtual ~ISelfHostedInstallSshSession() = default;
    [[nodiscard]] virtual SelfHostedInstallHost connect(
        std::string_view ipv4, std::uint16_t port,
        std::stop_token stop, std::chrono::seconds budget) = 0;
    [[nodiscard]] virtual bool authenticate(
        std::string_view login, const profile::SecretBytes& password,
        std::stop_token stop, std::chrono::seconds budget) = 0;
    [[nodiscard]] virtual SelfHostedSshCommandReply execute(
        const QByteArray& command, std::stop_token stop,
        std::chrono::seconds budget) = 0;
    virtual void close() noexcept = 0;
};

// No process execution, agent access, fleet endpoints, stored password, SSH
// reconnection, or shell fragments from the UI. Call only from a worker thread.
class Libssh2SelfHostedInstallRemote final : public ISelfHostedInstallRemote {
public:
    Libssh2SelfHostedInstallRemote();
    Libssh2SelfHostedInstallRemote(
        std::unique_ptr<ISelfHostedInstallSshSession> session,
        QByteArray embeddedInstaller);
    ~Libssh2SelfHostedInstallRemote() override;

    [[nodiscard]] SelfHostedInstallHost connect(
        std::string_view ipv4, std::uint16_t port,
        std::stop_token stop, std::chrono::seconds budget) override;
    [[nodiscard]] bool authenticate(
        std::string_view login, const profile::SecretBytes& password,
        std::stop_token stop, std::chrono::seconds budget) override;
    [[nodiscard]] SelfHostedInstallPreflight preflight(
        const SelfHostedInstallPlan& plan, std::stop_token stop,
        std::chrono::seconds budget) override;
    [[nodiscard]] SelfHostedInstallReply install(
        const SelfHostedInstallPlan& plan, std::stop_token stop,
        std::chrono::seconds budget) override;
    void close() noexcept override;

private:
    [[nodiscard]] bool matchesConnection(const SelfHostedInstallPlan& plan) const noexcept;
    std::unique_ptr<ISelfHostedInstallSshSession> session_;
    QByteArray installer_;
    std::string ipv4_;
    std::string login_;
    std::uint16_t port_{0U};
    bool connected_{false};
    bool authenticated_{false};
    bool preflightAccepted_{false};
    QByteArray approvedPlan_;
};

} // namespace devour::client
