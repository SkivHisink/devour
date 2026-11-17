#pragma once

#include "client_runtime/RuntimeOwnerLease.h"

#include <string_view>

namespace devour::client_runtime {

// A16 supplies a buildable headless composition boundary. The canonical UID
// owner, authenticated socket, active-session grant and agent dispatch belong
// to A17. None of these declarations opens a transport or constructs stores.
enum class LinuxRuntimeFeature { UidOwner, ControlSocket, SessionGrant, AgentDispatch };

struct LinuxRuntimeCapability {
    bool supported{};
    std::string_view refusal;
};

[[nodiscard]] LinuxRuntimeCapability linuxRuntimeCapability(LinuxRuntimeFeature) noexcept;
[[nodiscard]] const char* linuxRuntimeUnsupportedMessage() noexcept;

// Fail before RuntimeFactoryHost can construct accounts, workers or a writer.
// In particular, a Linux UID is never projected into a Windows SID namespace.
class LinuxRuntimeOwnerLeaseProvider final : public RuntimeOwnerLeaseProvider {
public:
    [[nodiscard]] RuntimeOwnerAcquisition acquire() override;
};

} // namespace devour::client_runtime
