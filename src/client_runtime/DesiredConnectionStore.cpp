#include "client_runtime/DesiredConnectionStore.h"
#include <algorithm>
namespace devour::client_runtime {
namespace {
bool text(const std::string& s) noexcept {
    return !s.empty() && s.size()<=256U && std::all_of(s.begin(),s.end(),[](unsigned char c){return c>=0x20U && c!=0x7fU;});
}
}
bool validRuntimeBinding(const RuntimeConnectionBinding& b) noexcept {
    return text(b.accountId) && text(b.profileId) && text(b.deviceId) && b.manifestVersion!=0U && text(b.route) && text(b.protocol);
}
bool validRuntimeReceipt(const RuntimeConnectionReceipt& r) noexcept {
    return text(r.operationId) && validRuntimeBinding(r.binding) && r.requestGeneration!=0U && r.coreGeneration!=0U &&
        r.serviceGeneration!=0U && text(r.principalId) && text(r.machineId) && text(r.selectionId) && text(r.sessionId);
}
}
