#include "client_runtime/PlatformCompositionLinux.h"

namespace devour::client_runtime {

LinuxRuntimeCapability linuxRuntimeCapability(const LinuxRuntimeFeature feature) noexcept
{
    switch (feature) {
    case LinuxRuntimeFeature::UidOwner:
        return {false, "linux_uid_owner_unsupported_until_a17"};
    case LinuxRuntimeFeature::ControlSocket:
        return {false, "linux_control_socket_unsupported_until_a17"};
    case LinuxRuntimeFeature::SessionGrant:
        return {false, "linux_session_grants_unsupported_until_a17"};
    case LinuxRuntimeFeature::AgentDispatch:
        return {false, "linux_agent_dispatch_unsupported_until_a17"};
    }
    return {false, "linux_platform_unsupported_until_a17"};
}

const char* linuxRuntimeUnsupportedMessage() noexcept
{
    return "unsupported until A17: Linux UID owner, control socket, session grants and agent dispatch";
}

RuntimeOwnerAcquisition LinuxRuntimeOwnerLeaseProvider::acquire()
{
    return {RuntimeOwnerStatus::Unavailable, {}};
}

} // namespace devour::client_runtime
