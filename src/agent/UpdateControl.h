#pragma once
#include "agent/DiagnosticActor.h"
#include "agent/LocalAgentContract.h"
#include "client/UpdateAuthorizationStore.h"
#include "client/UpdateReleaseTrust.h"
#include <functional>
#include <string>
namespace devour::agent {
struct UpdatePrepareRequest {
    std::string operationId;
    std::string signedManifest;
    std::string artifactSourcePath;
};
struct UpdatePrepareResult {
    LocalAgentError error{LocalAgentError::CapabilityUnavailable};
    bool prepared{false};
    std::string operationId;
};
bool isValidUpdatePrepareRequest(const UpdatePrepareRequest&) noexcept;
std::string updatePrepareIdempotencyKey(const UpdatePrepareRequest&);
struct AuthenticatedUpdatePrepareOptions {
    profile::TrustedSigningKeys updateKeys;
    std::string installedVersion;
    std::string installedChannel;
    // Supplied by trusted service composition, never a flag from wire/UI.
    std::function<bool()> policyAllowsUpdate;
};
class AuthenticatedUpdatePrepareService final {
public:
    AuthenticatedUpdatePrepareService(client::UpdateAuthorizationStore&,const profile::IWallClock&,
        AuthenticatedUpdatePrepareOptions);
    UpdatePrepareResult prepare(const AuthenticatedDiagnosticActor&,const UpdatePrepareRequest&);
private:
    client::UpdateAuthorizationStore& store_;
    const profile::IWallClock& clock_;
    AuthenticatedUpdatePrepareOptions options_;
};
} // namespace devour::agent
