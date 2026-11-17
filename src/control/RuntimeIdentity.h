#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

namespace devour::control {

enum class RuntimePeerRole : std::uint8_t { Frontend=1, Runtime=2 };
struct RuntimePrincipal {
    std::string sid;
    std::uint64_t logonId{};
    std::uint32_t sessionId{};
    bool operator==(const RuntimePrincipal&) const = default;
};
struct RuntimeIdentity {
    std::uint32_t processId{};
    std::uint64_t creationTime{};
    std::string sid;
    std::uint64_t logonId{};
    std::uint32_t sessionId{};
    RuntimePeerRole role{RuntimePeerRole::Frontend};
    std::string imagePath, imageSha256, imageVersion;
    bool operator==(const RuntimeIdentity&) const = default;
    [[nodiscard]] RuntimePrincipal principal() const { return {sid,logonId,sessionId}; }
};
inline constexpr std::size_t RuntimeMaximumPipeFrameBytes=1024U*1024U;
struct RuntimeEndpointPolicy {
    std::string pipeName;
    RuntimePrincipal principal;
    bool firstInstance{true}, localOnly{true}, sidAndSystemOnly{true};
    std::size_t maxFrameBytes{RuntimeMaximumPipeFrameBytes};
};
[[nodiscard]] bool canonicalRuntimeSid(std::string_view) noexcept;
[[nodiscard]] bool canonicalRuntimeImagePath(std::string_view) noexcept;
[[nodiscard]] bool canonicalRuntimeImageVersion(std::string_view) noexcept;
[[nodiscard]] bool canonicalRuntimeSha256(std::string_view) noexcept;
[[nodiscard]] std::string runtimePipeName(const RuntimePrincipal&);
[[nodiscard]] bool validRuntimeEndpointPolicy(const RuntimeEndpointPolicy&) noexcept;

// Native instances own the process, token, installed image and ancestor handles.
// Test implementations model a held process only; they do not prove OS identity.
class RuntimePeerLifetime {
public:
    virtual ~RuntimePeerLifetime()=default;
    [[nodiscard]] virtual std::optional<RuntimeIdentity> observe() const noexcept=0;
};
class WindowsRuntimePeerVerifier;
class AuthenticatedRuntimePeer final {
public:
    [[nodiscard]] const RuntimeIdentity& identity() const noexcept { return identity_; }
    [[nodiscard]] bool current() const noexcept;
    [[nodiscard]] bool contractOnly() const noexcept { return contractOnly_; }
private:
    friend class WindowsRuntimePeerVerifier;
    AuthenticatedRuntimePeer(RuntimeIdentity,std::shared_ptr<const RuntimePeerLifetime>,bool);
    RuntimeIdentity identity_;
    std::shared_ptr<const RuntimePeerLifetime> lifetime_;
    bool contractOnly_{};
};

} // namespace devour::control
