#include "agent/UpdateControl.h"
#include "profile/OpenSslCrypto.h"
#include <nlohmann/json.hpp>
#include <algorithm>
#include <utility>
namespace devour::agent {
bool isValidUpdatePrepareRequest(const UpdatePrepareRequest& r) noexcept {
    if(!client::isValidUpdateOperationId(r.operationId) || r.signedManifest.empty() ||
        r.signedManifest.size()>client::MaxUpdateReleaseManifestBytes || r.artifactSourcePath.size()<4 ||
        r.artifactSourcePath.size()>client::MaxUpdateArtifactSourcePathBytes || r.artifactSourcePath[1]!=':' ||
        (r.artifactSourcePath[2]!='/' && r.artifactSourcePath[2]!='\\'))return false;
    if(!((r.artifactSourcePath[0]>='A' && r.artifactSourcePath[0]<='Z') ||
        (r.artifactSourcePath[0]>='a' && r.artifactSourcePath[0]<='z')))return false;
    for(std::size_t i=0;i<r.artifactSourcePath.size();++i){const auto c=static_cast<unsigned char>(r.artifactSourcePath[i]);
        if(c<32 || c=='"' || (c==':' && i!=1))return false;}
    return r.artifactSourcePath.find("/../")==std::string::npos && r.artifactSourcePath.find("\\..\\")==std::string::npos;
}
std::string updatePrepareIdempotencyKey(const UpdatePrepareRequest& r) {
    if(!isValidUpdatePrepareRequest(r))return {};
    const auto digest=profile::sha256("devour-update-prepare-v1:"+nlohmann::json::array({r.operationId,r.signedManifest,r.artifactSourcePath}).dump());
    if(!digest)return {};
    constexpr char digits[]="0123456789abcdef";std::string result;
    for(const auto b:*digest){result.push_back(digits[b>>4]);result.push_back(digits[b&15]);}return result;
}
AuthenticatedUpdatePrepareService::AuthenticatedUpdatePrepareService(client::UpdateAuthorizationStore& store,
    const profile::IWallClock& clock,AuthenticatedUpdatePrepareOptions options)
    :store_(store),clock_(clock),options_(std::move(options)){}
UpdatePrepareResult AuthenticatedUpdatePrepareService::prepare(const AuthenticatedDiagnosticActor& actor,const UpdatePrepareRequest& request) {
    if(!actor.hasProtectionScope() || !actor.alive())return {.error=LocalAgentError::AuthenticationRequired};
    if(options_.updateKeys.empty() || !options_.policyAllowsUpdate || !options_.policyAllowsUpdate())return {};
    if(!isValidUpdatePrepareRequest(request))return {.error=LocalAgentError::InvalidRequest};
    const auto loaded=store_.load();if(!loaded.loaded())return {.error=LocalAgentError::Rejected};
    const auto now=std::chrono::duration_cast<std::chrono::seconds>(clock_.now().time_since_epoch()).count();
    if(now<0 || static_cast<std::uint64_t>(now)<loaded.record.lastTrustedUnixSeconds)return {.error=LocalAgentError::Rejected};
    client::UpdateReleaseTrustPolicy policy;
    policy.expectedChannel=options_.installedChannel;policy.installedVersion=options_.installedVersion;
    policy.currentAuthorizedFloor=loaded.record.authorizedFloor;policy.policyRolloutAllowed=true;
    policy.lastTrustedUnixSeconds=loaded.record.lastTrustedUnixSeconds;
    policy.rolloutDeviceId=loaded.record.machineRolloutId;policy.trustedUpdateKeys=options_.updateKeys;
    client::UpdateReleaseTrustService trust(std::move(policy),clock_);
    const auto accepted=trust.accept(request.signedManifest);
    if(!accepted.accepted() || !actor.alive())return {.error=LocalAgentError::Rejected};
    client::UpdateAuthorizationReserveRequest prepare;
    prepare.releaseSeq=accepted.manifest->releaseSeq;prepare.manifestDigest=accepted.manifest->canonicalUnsignedSha256;
    prepare.operationId=request.operationId;prepare.previousVersion=options_.installedVersion;prepare.channel=options_.installedChannel;
    prepare.manifestBytes.assign(request.signedManifest.begin(),request.signedManifest.end());prepare.artifactSourcePath=request.artifactSourcePath;
    for(std::size_t i=0;i<32;++i){const auto nibble=[](char c){return c<='9'?c-'0':c-'a'+10;};
        prepare.artifactDigest[i]=static_cast<std::uint8_t>((nibble(accepted.manifest->artifact.sha256[i*2])<<4)|nibble(accepted.manifest->artifact.sha256[i*2+1]));}
    prepare.callerPrincipalDigest=actor.principalKey();prepare.callerLogonDigest=actor.logonKey();
    const auto result=store_.prepare(prepare);
    if(result.reserved() && store_.recordTrustedClock(static_cast<std::uint64_t>(now))!=client::UpdateAuthorizationStoreError::None)
        return {.error=LocalAgentError::Rejected};
    return result.reserved()?UpdatePrepareResult{LocalAgentError::None,true,request.operationId}:UpdatePrepareResult{LocalAgentError::Rejected,false,{}};
}
} // namespace devour::agent
