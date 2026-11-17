#include "agent/ResumableOpenVpnLanSession.h"
#include <openssl/rand.h>
#include <algorithm>
#include <stdexcept>

namespace devour::agent {
ResumableOpenVpnLanSession::ResumableOpenVpnLanSession(std::shared_ptr<IOpenVpnLanSession> inner)
    : inner_(std::move(inner)) { if (!inner_) throw std::invalid_argument("missing LAN runtime"); }
OpenVpnLanConnectRequest ResumableOpenVpnLanSession::clone(const OpenVpnLanConnectRequest& source)
{
    return {.profile = profile::SecretBytes(std::vector<std::uint8_t>(source.profile.bytes().begin(), source.profile.bytes().end())),
        .routesText = source.routesText, .serverNameOverride = source.serverNameOverride};
}
OpenVpnLanStatus ResumableOpenVpnLanSession::connect(OpenVpnLanConnectRequest request, std::string key)
{
    std::scoped_lock lock(mutex_);
    if (!isValidOpenVpnLanConnectRequest(request)) return {.error = LocalAgentError::InvalidRequest};
    protection::Digest32 nextProof{};
    if (RAND_bytes(nextProof.data(), static_cast<int>(nextProof.size())) != 1)
        return {.error = LocalAgentError::Unavailable};
    const bool sameCredentialLease = resume_ && resume_->routesText == request.routesText &&
        resume_->serverNameOverride == request.serverNameOverride &&
        std::ranges::equal(resume_->profile.bytes(), request.profile.bytes());
    auto retained = clone(request);
    const auto result = inner_->connect(std::move(request), std::move(key));
    if (result.error == LocalAgentError::None && result.connected && result.nativeAuthenticated) {
        // An opaque random receipt identifies this exact in-memory credential
        // lease; no password-derived fingerprint is stored in the journal.
        if (!sameCredentialLease) proof_ = nextProof;
        resume_ = std::move(retained);
    }
    return result;
}
OpenVpnLanStatus ResumableOpenVpnLanSession::disconnect(std::string key)
{
    std::scoped_lock lock(mutex_); resume_.reset(); proof_ = {};
    return inner_->disconnect(std::move(key));
}
OpenVpnLanStatus ResumableOpenVpnLanSession::status() { return inner_->status(); }
OpenVpnLanStatus ResumableOpenVpnLanSession::releaseProtection(std::string key)
{ return inner_->releaseProtection(std::move(key)); }
bool ResumableOpenVpnLanSession::acknowledge(std::string_view key) noexcept { return inner_->acknowledge(key); }
void ResumableOpenVpnLanSession::abandon(std::string_view key) noexcept
{ inner_->abandon(key); forgetResume(); }
OpenVpnLanStatus ResumableOpenVpnLanSession::stopForPause(std::string key)
{
    std::scoped_lock lock(mutex_);
    const auto result = inner_->disconnect(key);
    if (result.error == LocalAgentError::None && !result.connected && !result.cleanupRequired)
        (void)inner_->acknowledge(key);
    return result;
}
OpenVpnLanStatus ResumableOpenVpnLanSession::resumeForPause(std::string key)
{
    std::scoped_lock lock(mutex_);
    if (!resume_) return {.error = LocalAgentError::Unavailable, .errorCode = "lan_restore_required"};
    const auto result = inner_->connect(clone(*resume_), key);
    if (result.error == LocalAgentError::None && result.connected && result.nativeAuthenticated && !result.cleanupRequired)
        (void)inner_->acknowledge(key);
    return result;
}
protection::Digest32 ResumableOpenVpnLanSession::resumeProof() const noexcept
{ std::scoped_lock lock(mutex_); return proof_; }
void ResumableOpenVpnLanSession::forgetResume() noexcept
{ std::scoped_lock lock(mutex_); resume_.reset(); proof_ = {}; }
} // namespace devour::agent
