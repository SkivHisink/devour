#pragma once

#include <array>
#include <cstdint>
#include <memory>
#include <utility>

namespace devour::agent {

// Service-private held identity. No SID/logon/PID/creation fields are accepted
// from GUI, encoded in IPC or included in diagnostic reports.
class IDiagnosticActorLifetime {
public:
    virtual ~IDiagnosticActorLifetime() = default;
    [[nodiscard]] virtual bool alive() const noexcept = 0;
};
class DiagnosticActorFactory;
class DiagnosticActorTestFixture;

class AuthenticatedDiagnosticActor final {
public:
    using OwnerKey = std::array<std::uint8_t, 32U>;
    AuthenticatedDiagnosticActor() = default;
    [[nodiscard]] bool authenticated() const noexcept { return lifetime_ && authorizationEpoch_ != 0U; }
    [[nodiscard]] bool alive() const noexcept { return authenticated() && lifetime_->alive(); }
    [[nodiscard]] const OwnerKey& ownerKey() const noexcept { return ownerKey_; }
    [[nodiscard]] std::uint64_t authorizationEpoch() const noexcept { return authorizationEpoch_; }
    // C6 durable ownership is independent of the GUI process lifetime. Both
    // digests are derived from the verified kernel token, never IPC fields.
    [[nodiscard]] const OwnerKey& principalKey() const noexcept { return principalKey_; }
    [[nodiscard]] const OwnerKey& logonKey() const noexcept { return logonKey_; }
    [[nodiscard]] bool hasProtectionScope() const noexcept
    { return authenticated() && principalKey_ != OwnerKey{} && logonKey_ != OwnerKey{}; }
    [[nodiscard]] bool sameOwner(const AuthenticatedDiagnosticActor& other) const noexcept
    { return authenticated() && other.authenticated() && ownerKey_ == other.ownerKey_ && authorizationEpoch_ == other.authorizationEpoch_; }
private:
    AuthenticatedDiagnosticActor(OwnerKey key, const std::uint64_t epoch,
        std::shared_ptr<const IDiagnosticActorLifetime> lifetime,
        OwnerKey principal = {}, OwnerKey logon = {})
        : ownerKey_(key), principalKey_(principal), logonKey_(logon),
          authorizationEpoch_(epoch), lifetime_(std::move(lifetime)) { }
    OwnerKey ownerKey_{};
    OwnerKey principalKey_{};
    OwnerKey logonKey_{};
    std::uint64_t authorizationEpoch_{0U};
    std::shared_ptr<const IDiagnosticActorLifetime> lifetime_;
    friend class DiagnosticActorFactory; // Defined only by verified kernel identity source.
    friend class DiagnosticActorTestFixture; // Defined only in offline fixture tests.
};

} // namespace devour::agent
