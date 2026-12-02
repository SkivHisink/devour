#include "app/ClientLifecycleComposition.h"

#include "agent/ProtocolDescriptor.h"

#include <algorithm>
#include <chrono>
#include <ranges>
#include <string>
#include <unordered_set>

namespace devour::app {

failover::FailoverPolicy connectionPolicyFromManifest(
    const profile::ManifestFailoverPolicy& manifestPolicy)
{
    return {
        .failureThreshold = manifestPolicy.failureThreshold,
        // Match the privileged native watchdog's LTE floor. A shorter UI
        // window must not replace a still-valid pending native connection.
        // This affects waiting only; signed profile expiry stays independent.
#if defined(__ANDROID__)
        // VpnService performs protected socket setup and an authenticated
        // handshake (WG/AWG 25s, OpenVPN 45s) before publishing Active.
        // This is only the observer's wait; signed lease/AAD stays unchanged.
        .connectGrace = (std::max)(std::chrono::seconds(55), manifestPolicy.connectGrace),
#else
        .connectGrace = (std::max)(std::chrono::seconds(15), manifestPolicy.connectGrace),
#endif
        .candidateCooldown = manifestPolicy.candidateCooldown,
        .minimumDwell = manifestPolicy.minimumDwell,
        .maxAutomaticSwitches =
            manifestPolicy.maxSwitchesPer15Minutes,
        .switchWindow = std::chrono::minutes(15),
        .preemptToPrimary = manifestPolicy.preemptToPrimary,
    };
}

std::unordered_set<std::string>
publicCatalogProtocolsFromAgent(
    const agent::LocalAgentCapabilities& capabilities)
{
    if (!capabilities.available ||
        capabilities.protocolVersion !=
            agent::LocalAgentProtocolVersion ||
        capabilities.maximumRequestBytes == 0U ||
        capabilities.maximumRequestBytes >
            agent::MaximumAgentRequestBytes ||
        !capabilities.sessionCommandsAvailable ||
        !capabilities.healthCommandAvailable) {
        return {};
    }

    std::unordered_set<std::string> publicProtocols;
    for (const std::string& protocol :
         capabilities.supportedProtocols) {
        const agent::ProtocolDescriptor* const descriptor =
            agent::findProtocolDescriptor(protocol);
        if (descriptor != nullptr) {
            publicProtocols.emplace(
                descriptor->publicCatalogCode);
        }
    }
    return publicProtocols;
}

} // namespace devour::app
