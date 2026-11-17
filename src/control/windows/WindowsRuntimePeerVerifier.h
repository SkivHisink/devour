#pragma once
#include "control/windows/WindowsFrontendReceipt.h"
#include <functional>
namespace devour::control {
struct RuntimePeerEvidence {
    RuntimeIdentity identity;
    WindowsFrontendReceipt protectedReceipt;
    std::shared_ptr<const RuntimePeerLifetime> lifetime;
    std::string endpointName;
    bool localEndpoint{}, firstInstance{}, sidAndSystemAcl{};
    // Includes a held installed root whose trusted owner/writer ACL is protected
    // from inheritance. Children may inherit only within that protected root.
    bool protectedInstalledImage{}, protectedReceiptFile{}, pathHasReparsePoint{};
};
// Explicitly inert contract injection. These observations do not constitute
// kernel, ACL, logon, process or protected-installed-image evidence (A12).
class ContractRuntimePeerFactsProvider {
public:
    virtual ~ContractRuntimePeerFactsProvider()=default;
    [[nodiscard]] virtual std::optional<RuntimePeerEvidence> capture(
        std::uintptr_t pipe,RuntimePeerRole expectedRole) const=0;
};
struct WindowsRuntimePeerConfiguration {
    RuntimeEndpointPolicy endpoint;
    // Root must have SE_DACL_PROTECTED and trusted owner/writers. Missing pins,
    // unprotected roots and unavailable identity queries are typed refusals;
    // this module does not provision or repair installation trust (A8).
    std::string installedRoot, frontendReceiptPath, runtimeReceiptPath;
    std::uint64_t expectedTrustEpoch{};
    std::string expectedServiceSha256;
};
class WindowsRuntimePeerVerifier final {
public:
    // Configuration is trusted in-process configuration, never handshake data.
    explicit WindowsRuntimePeerVerifier(WindowsRuntimePeerConfiguration);
    [[nodiscard]] static WindowsRuntimePeerVerifier forContractTests(
        RuntimeEndpointPolicy,std::shared_ptr<const ContractRuntimePeerFactsProvider>,
        std::uint64_t expectedTrustEpoch = 0U,std::string expectedServiceSha256 = {});
    [[nodiscard]] std::shared_ptr<const AuthenticatedRuntimePeer> verify(
        std::uintptr_t pipe,RuntimePeerRole expectedRole) const noexcept;
private:
    WindowsRuntimePeerVerifier(RuntimeEndpointPolicy,
        std::function<std::optional<RuntimePeerEvidence>(std::uintptr_t,RuntimePeerRole)>,bool,
        std::uint64_t,std::string);
    RuntimeEndpointPolicy policy_;
    std::uint64_t expectedTrustEpoch_{};
    std::string expectedServiceSha256_;
    std::function<std::optional<RuntimePeerEvidence>(std::uintptr_t,RuntimePeerRole)> capture_;
    bool contractOnly_{};
};
}
