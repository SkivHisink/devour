#include "client_runtime/OperationLedger.h"
#include <algorithm>
#include "profile/OpenSslCrypto.h"
#include <optional>
#include <set>
namespace devour::client_runtime {
namespace {
std::optional<std::array<std::size_t,4U>> idBits(const std::string& id) {
    const auto digest=profile::sha256("Devour.RuntimeUsedId.v1:"+id); if(!digest) return {};
    std::array<std::size_t,4U> out{};
    for(std::size_t i=0;i<out.size();++i)
        out[i]=(static_cast<std::size_t>((*digest)[i*2U])<<8U)|(*digest)[i*2U+1U];
    return out;
}
bool kindValid(RuntimeOperationKind k) { return k>=RuntimeOperationKind::Start && k<=RuntimeOperationKind::Workflow; }
bool phaseValid(RuntimeOperationPhase p) { return p>=RuntimeOperationPhase::Queued && p<=RuntimeOperationPhase::OutcomeUnknown; }
bool digestValid(const std::string& s) {
    return s.size()==64U && std::all_of(s.begin(),s.end(),[](char c){return (c>='0'&&c<='9') || (c>='a'&&c<='f');});
}
bool operationIdValid(const std::string& id) {
    return !id.empty() && id.size()<=256U &&
        std::all_of(id.begin(),id.end(),[](unsigned char c){return c>=0x20U && c!=0x7fU;});
}
bool parametersValid(const RuntimeOperationRecord& record) {
    if(!record.admittedParameters) return true; // Legacy A4 state has no original proof.
    const auto& p=*record.admittedParameters;
    if(!p.targetOperationId.empty() &&
        (record.token.kind!=RuntimeOperationKind::Cancel || !operationIdValid(p.targetOperationId))) return false;
    if(record.token.kind==RuntimeOperationKind::Start)
        return validRuntimeBinding(p.binding) && p.expectedReceipt && validRuntimeReceipt(*p.expectedReceipt) &&
            p.expectedReceipt->operationId==record.token.operationId && p.expectedReceipt->binding==p.binding;
    return p.binding==RuntimeConnectionBinding{} && !p.expectedReceipt;
}
}
bool terminalRuntimeOperation(RuntimeOperationPhase p) noexcept {
    return p==RuntimeOperationPhase::Succeeded || p==RuntimeOperationPhase::Failed ||
        p==RuntimeOperationPhase::Revoked || p==RuntimeOperationPhase::OutcomeUnknown;
}
const RuntimeOperationRecord* findRuntimeOperation(const RuntimeStateSnapshot& s,const std::string& id) noexcept {
    const auto it=std::find_if(s.operations.begin(),s.operations.end(),[&](const auto& r){return r.token.operationId==id;});
    return it==s.operations.end()?nullptr:&*it;
}
bool validRuntimeState(const RuntimeStateSnapshot& s) noexcept {
    try {
        if(s.operations.size()>RuntimeOperationRetention || s.cancelEpoch>s.revision || s.revokedThrough>s.revision) return false;
        if(s.revision==0U)
            return s.cancelEpoch==0U && s.revokedThrough==0U && s.desired==DesiredConnectionState{} && s.operations.empty() &&
                std::all_of(s.usedOperationIds.begin(),s.usedOperationIds.end(),[](auto v){return v==0U;});
        if(s.desired.revision==0U || s.desired.revision>s.revision || s.desired.operationId.empty()) return false;
        if(s.desired.connected) {
            if(s.desired.revision<=s.revokedThrough || !validRuntimeBinding(s.desired.binding) || !s.desired.expectedReceipt ||
                !validRuntimeReceipt(*s.desired.expectedReceipt) || s.desired.expectedReceipt->operationId!=s.desired.operationId ||
                s.desired.expectedReceipt->binding!=s.desired.binding) return false;
        } else if(s.desired.binding!=RuntimeConnectionBinding{} || s.desired.expectedReceipt) return false;
        std::set<std::string> ids;
        for(const auto& r:s.operations) {
            const auto& t=r.token;
            if(t.operationId.empty() || t.operationId.size()>256U || !ids.insert(t.operationId).second || !runtimeOperationWasUsed(s,t.operationId) ||
                !kindValid(t.kind) || !phaseValid(r.phase) || !digestValid(r.parameterDigest) || !parametersValid(r) ||
                t.desiredRevision==0U || t.desiredRevision>s.revision || t.cancelEpoch>s.cancelEpoch) return false;
            if(r.lastNativeOutcome<RuntimeNativeOutcome::Succeeded || r.lastNativeOutcome>RuntimeNativeOutcome::OutcomeUnknown ||
                r.lastNativeBoundary.size()>64U || r.nativeSequence>s.revision ||
                r.lastNativeSelectionId.size()>256U ||
                !std::all_of(r.lastNativeBoundary.begin(),r.lastNativeBoundary.end(),[](unsigned char c){return c>=0x20U && c!=0x7fU;}) ||
                !std::all_of(r.lastNativeSelectionId.begin(),r.lastNativeSelectionId.end(),[](unsigned char c){return c>=0x20U && c!=0x7fU;}))
                return false;
            if(r.nativeSequence==0U) {
                if(!r.lastNativeBoundary.empty() || !r.lastNativeSelectionId.empty() ||
                    r.lastNativeOutcome!=RuntimeNativeOutcome::OutcomeUnknown) return false;
            } else if(r.lastNativeBoundary.empty()) return false;
            if(r.phase==RuntimeOperationPhase::NativePending &&
                (r.nativeSequence==0U || r.lastNativeOutcome!=RuntimeNativeOutcome::OutcomeUnknown)) return false;
            // A workflow records an effect in its own service. It never grants
            // native tunnel authority or stores a native completion receipt.
            if(t.kind==RuntimeOperationKind::Workflow &&
                (r.phase==RuntimeOperationPhase::NativePending || r.nativeSequence!=0U || r.receipt)) return false;
            if(t.kind==RuntimeOperationKind::Start) {
                if(!validRuntimeBinding(t.binding) || !t.expectedReceipt || !validRuntimeReceipt(*t.expectedReceipt) ||
                    t.expectedReceipt->operationId!=t.operationId || t.expectedReceipt->binding!=t.binding) return false;
            } else if(t.binding!=RuntimeConnectionBinding{} || t.expectedReceipt) return false;
            if(terminalRuntimeOperation(r.phase)) {
                if(r.completedRevision==0U || r.completedRevision>s.revision) return false;
            } else if(r.completedRevision!=0U || r.receipt) return false;
            if(r.receipt && (!validRuntimeReceipt(*r.receipt) || !t.expectedReceipt || *r.receipt!=*t.expectedReceipt)) return false;
            if(r.phase==RuntimeOperationPhase::Succeeded && t.kind==RuntimeOperationKind::Start && !r.receipt) return false;
            if(r.phase!=RuntimeOperationPhase::Succeeded && r.receipt) return false;
        }
        const auto* current=findRuntimeOperation(s,s.desired.operationId);
        return current && current->token.desiredRevision==s.desired.revision && current->token.cancelEpoch==s.cancelEpoch &&
            (current->token.kind==RuntimeOperationKind::Start)==s.desired.connected &&
            (!s.desired.connected || (current->token.binding==s.desired.binding && current->token.expectedReceipt==s.desired.expectedReceipt));
    } catch(...) { return false; }
}
bool runtimeOperationWasUsed(const RuntimeStateSnapshot& s,const std::string& id) {
    const auto bits=idBits(id); if(!bits) return true;
    for(const auto bit:*bits) if((s.usedOperationIds[bit/8U] & static_cast<std::uint8_t>(1U<<(bit%8U)))==0U) return false;
    return true;
}
bool rememberRuntimeOperation(RuntimeStateSnapshot& s,const std::string& id) {
    const auto bits=idBits(id); if(!bits) return false;
    for(const auto bit:*bits) s.usedOperationIds[bit/8U]|=static_cast<std::uint8_t>(1U<<(bit%8U));
    return true;
}
void retainRuntimeOperations(RuntimeStateSnapshot& s) {
    while(s.operations.size()>RuntimeOperationRetention) {
        const auto it=std::find_if(s.operations.begin(),s.operations.end(),[&](const auto& r) {
            return r.token.operationId!=s.desired.operationId && terminalRuntimeOperation(r.phase);
        });
        if(it==s.operations.end()) return;
        s.operations.erase(it);
    }
}
}
