#include "client_runtime/RuntimeStateTransaction.h"
#include "profile/OpenSslCrypto.h"
#include <nlohmann/json.hpp>
#include <algorithm>
#include <limits>
#include <set>
#include <string_view>
#include <stdexcept>
#include <utility>
namespace devour::client_runtime {
namespace {
using Json=nlohmann::json;
constexpr std::size_t MaximumRuntimeStateBytes=256U*1024U;
bool keys(const Json& j,std::initializer_list<const char*> names) {
    if(!j.is_object() || j.size()!=names.size()) return false;
    return std::all_of(names.begin(),names.end(),[&](const char* n){return j.contains(n);});
}
std::uint64_t number(const Json& j,const char* name) {
    if(!j.at(name).is_number_unsigned()) throw std::runtime_error("invalid unsigned runtime field");
    return j.at(name).get<std::uint64_t>();
}
std::string string(const Json& j,const char* name) {
    if(!j.at(name).is_string()) throw std::runtime_error("invalid runtime text field");
    auto s=j.at(name).get<std::string>();
    if(s.size()>256U) throw std::runtime_error("oversized runtime text");
    return s;
}
Json bindingJson(const RuntimeConnectionBinding& b) {
    return {{"account",b.accountId},{"profile",b.profileId},{"device",b.deviceId},
        {"manifest",b.manifestVersion},{"route",b.route},{"protocol",b.protocol}};
}
RuntimeConnectionBinding bindingFrom(const Json& j) {
    if(!keys(j,{"account","profile","device","manifest","route","protocol"})) throw std::runtime_error("runtime binding schema");
    return {string(j,"account"),string(j,"profile"),string(j,"device"),number(j,"manifest"),string(j,"route"),string(j,"protocol")};
}
Json receiptJson(const RuntimeConnectionReceipt& r) {
    return {{"operation",r.operationId},{"binding",bindingJson(r.binding)},{"request",r.requestGeneration},
        {"core",r.coreGeneration},{"service",r.serviceGeneration},{"principal",r.principalId},
        {"machine",r.machineId},{"selection",r.selectionId},{"session",r.sessionId}};
}
RuntimeConnectionReceipt receiptFrom(const Json& j) {
    if(!keys(j,{"operation","binding","request","core","service","principal","machine","selection","session"}))
        throw std::runtime_error("runtime receipt schema");
    return {string(j,"operation"),bindingFrom(j.at("binding")),number(j,"request"),number(j,"core"),
        number(j,"service"),string(j,"principal"),string(j,"machine"),string(j,"selection"),string(j,"session")};
}
Json optionalReceipt(const std::optional<RuntimeConnectionReceipt>& r) { return r?receiptJson(*r):Json(nullptr); }
std::optional<RuntimeConnectionReceipt> receiptOptional(const Json& j) {
    return j.is_null()?std::optional<RuntimeConnectionReceipt>{}:receiptFrom(j);
}
Json tokenJson(const RuntimeOperationToken& t) {
    return {{"operation",t.operationId},{"kind",static_cast<unsigned>(t.kind)},{"desired_revision",t.desiredRevision},
        {"cancel_epoch",t.cancelEpoch},{"binding",bindingJson(t.binding)},{"expected_receipt",optionalReceipt(t.expectedReceipt)}};
}
RuntimeOperationToken tokenFrom(const Json& j) {
    if(!keys(j,{"operation","kind","desired_revision","cancel_epoch","binding","expected_receipt"}))
        throw std::runtime_error("runtime token schema");
    const auto kind=number(j,"kind");
    if(kind<1U || kind>static_cast<unsigned>(RuntimeOperationKind::Workflow)) throw std::runtime_error("runtime kind");
    return {string(j,"operation"),static_cast<RuntimeOperationKind>(kind),number(j,"desired_revision"),
        number(j,"cancel_epoch"),bindingFrom(j.at("binding")),receiptOptional(j.at("expected_receipt"))};
}
Json parametersJson(const RuntimeOperationParameters& p) {
    return {{"binding",bindingJson(p.binding)},{"expected_receipt",optionalReceipt(p.expectedReceipt)},
        {"target_operation",p.targetOperationId}};
}
RuntimeOperationParameters parametersFrom(const Json& j) {
    if(!keys(j,{"binding","expected_receipt","target_operation"}))
        throw std::runtime_error("runtime admission parameters schema");
    return {bindingFrom(j.at("binding")),receiptOptional(j.at("expected_receipt")),string(j,"target_operation")};
}
std::string usedIdsHex(const RuntimeStateSnapshot& s) {
    constexpr char hex[]="0123456789abcdef"; std::string out; out.reserve(s.usedOperationIds.size()*2U);
    for(const auto byte:s.usedOperationIds) { out.push_back(hex[byte>>4U]); out.push_back(hex[byte&15U]); }
    return out;
}
void readUsedIds(const Json& j,RuntimeStateSnapshot& s) {
    if(!j.is_string()) throw std::runtime_error("runtime used IDs schema");
    const auto value=j.get<std::string>();
    if(value.size()!=s.usedOperationIds.size()*2U) throw std::runtime_error("runtime used IDs bound");
    const auto nibble=[](char c)->unsigned {
        if(c>='0' && c<='9') return static_cast<unsigned>(c-'0');
        if(c>='a' && c<='f') return static_cast<unsigned>(c-'a'+10);
        throw std::runtime_error("runtime used IDs encoding");
    };
    for(std::size_t i=0;i<s.usedOperationIds.size();++i)
        s.usedOperationIds[i]=static_cast<std::uint8_t>((nibble(value[i*2U])<<4U)|nibble(value[i*2U+1U]));
}
Json stateJson(const RuntimeStateSnapshot& s) {
    Json operations=Json::array();
    for(const auto& r:s.operations) {
        Json operation={{"token",tokenJson(r.token)},{"parameter_digest",r.parameterDigest},
            {"phase",static_cast<unsigned>(r.phase)},{"receipt",optionalReceipt(r.receipt)},{"completed_revision",r.completedRevision},
            {"last_native_boundary",r.lastNativeBoundary},{"last_native_outcome",static_cast<unsigned>(r.lastNativeOutcome)},
            {"native_sequence",r.nativeSequence},{"last_native_selection_id",r.lastNativeSelectionId}};
        if(r.admittedParameters) operation["admitted_parameters"]=parametersJson(*r.admittedParameters);
        operations.push_back(std::move(operation));
    }
    return {{"schema",1U},{"revision",s.revision},{"cancel_epoch",s.cancelEpoch},{"revoked_through",s.revokedThrough},
        {"desired",{{"connected",s.desired.connected},{"revision",s.desired.revision},{"operation",s.desired.operationId},
            {"binding",bindingJson(s.desired.binding)},{"expected_receipt",optionalReceipt(s.desired.expectedReceipt)}}},
        {"operations",std::move(operations)},{"used_ids",usedIdsHex(s)}};
}
RuntimeStateSnapshot stateFrom(const Json& j) {
    if(!keys(j,{"schema","revision","cancel_epoch","revoked_through","desired","operations","used_ids"}) || number(j,"schema")!=1U)
        throw std::runtime_error("runtime state schema");
    RuntimeStateSnapshot s; s.revision=number(j,"revision"); s.cancelEpoch=number(j,"cancel_epoch"); s.revokedThrough=number(j,"revoked_through");
    readUsedIds(j.at("used_ids"),s);
    const auto& d=j.at("desired");
    if(!keys(d,{"connected","revision","operation","binding","expected_receipt"}) || !d.at("connected").is_boolean())
        throw std::runtime_error("runtime desired schema");
    s.desired={d.at("connected").get<bool>(),number(d,"revision"),string(d,"operation"),bindingFrom(d.at("binding")),
        receiptOptional(d.at("expected_receipt"))};
    const auto& operations=j.at("operations");
    if(!operations.is_array() || operations.size()>RuntimeOperationRetention) throw std::runtime_error("runtime ledger bound");
    for(const auto& r:operations) {
        if(!keys(r,{"token","parameter_digest","phase","receipt","completed_revision","last_native_boundary","last_native_outcome","native_sequence","last_native_selection_id"}) &&
            !keys(r,{"token","parameter_digest","phase","receipt","completed_revision","last_native_boundary","last_native_outcome","native_sequence","last_native_selection_id","admitted_parameters"}))
            throw std::runtime_error("runtime operation schema");
        const auto phase=number(r,"phase");
        if(phase<1U || phase>static_cast<unsigned>(RuntimeOperationPhase::OutcomeUnknown)) throw std::runtime_error("runtime phase");
        const auto native=number(r,"last_native_outcome");
        if(native>static_cast<unsigned>(RuntimeNativeOutcome::OutcomeUnknown)) throw std::runtime_error("runtime native outcome");
        s.operations.push_back({tokenFrom(r.at("token")),string(r,"parameter_digest"),static_cast<RuntimeOperationPhase>(phase),
            receiptOptional(r.at("receipt")),number(r,"completed_revision"),string(r,"last_native_boundary"),
            static_cast<RuntimeNativeOutcome>(native),number(r,"native_sequence"),string(r,"last_native_selection_id")});
        if(r.contains("admitted_parameters")) s.operations.back().admittedParameters=parametersFrom(r.at("admitted_parameters"));
    }
    return s;
}
std::string digest(const std::string& bytes) {
    const auto sha=profile::sha256(bytes); if(!sha) return {};
    constexpr char hex[]="0123456789abcdef";
    std::string out; out.reserve(64U);
    for(const auto c:*sha) { out.push_back(hex[c>>4U]); out.push_back(hex[c&15U]); }
    return out;
}
bool boundedDepth(std::span<const std::uint8_t> bytes) {
    int depth=0; bool quote=false,escape=false;
    for(const auto byte:bytes) {
        const auto c=static_cast<char>(byte);
        if(quote) { if(escape) escape=false; else if(c=='\\') escape=true; else if(c=='"') quote=false; }
        else if(c=='"') quote=true;
        else if(c=='[' || c=='{') { if(++depth>16) return false; }
        else if(c==']' || c=='}') { if(--depth<0) return false; }
    }
    return depth==0 && !quote;
}
RuntimeStateBytes safeRead(IRuntimeStateStorage& storage) {
    try { return storage.read(); } catch(...) { return {}; }
}
RuntimeStateLoad fromBytes(const RuntimeStateBytes& bytes) {
    if(bytes.error==RuntimeStateError::NotFound && bytes.bytes.empty()) return {RuntimeStateError::None,{}};
    if(bytes.error!=RuntimeStateError::None) return {bytes.error,{}};
    return decodeRuntimeState(bytes.bytes);
}
}
RuntimeStateTransaction::RuntimeStateTransaction(std::shared_ptr<IRuntimeStateStorage> storage,RuntimeCrashHook hook)
    : storage_(std::move(storage)),hook_(std::move(hook)) {}
bool RuntimeStateTransaction::admitted(const RuntimeMutationTicket& ticket,const std::function<void()>& mutation) const
{
    return ticket.run(mutation); // A4_OWNER_FENCE
}
RuntimeStateLoad RuntimeStateTransaction::load(const RuntimeMutationTicket& ticket) {
    RuntimeStateLoad result{RuntimeStateError::AdmissionDenied,{}};
    const bool allowed=admitted(ticket,[&] {
        const std::lock_guard lock(mutex_);
        result=storage_?fromBytes(safeRead(*storage_)):RuntimeStateLoad{};
    });
    if(!allowed) return {RuntimeStateError::AdmissionDenied,{}};
    return result;
}
RuntimeStateLoad RuntimeStateTransaction::update(const RuntimeMutationTicket& ticket,std::uint64_t expectedRevision,
    const std::function<RuntimeStateError(RuntimeStateSnapshot&)>& mutate) {
    RuntimeStateLoad result{RuntimeStateError::AdmissionDenied,{}};
    const bool allowed=admitted(ticket,[&] {
        const std::lock_guard lock(mutex_);
        if(!storage_ || !mutate) { result={RuntimeStateError::Unavailable,{}}; return; }
        const auto before=safeRead(*storage_); result=fromBytes(before);
        if(!result.loaded()) return;
        if(result.state.revision!=expectedRevision) { result.error=RuntimeStateError::StaleRevision; return; }
        if(expectedRevision==std::numeric_limits<std::uint64_t>::max()) { result.error=RuntimeStateError::Corrupt; return; }
        const auto original=result.state;
        ++result.state.revision;
        result.error=mutate(result.state);
        if(result.error!=RuntimeStateError::None) { result.state=original; return; }
        retainRuntimeOperations(result.state);
        if(!validRuntimeState(result.state)) { result.error=RuntimeStateError::InvalidTransition; result.state=original; return; }
        auto replacement=encodeRuntimeState(result.state);
        while(replacement.empty()) {
            const auto oldest=std::find_if(result.state.operations.begin(),result.state.operations.end(),[&](const auto& record) {
                return record.token.operationId!=result.state.desired.operationId && terminalRuntimeOperation(record.phase);
            });
            if(oldest==result.state.operations.end()) {
                result.error=RuntimeStateError::LedgerFull; result.state=original; return;
            }
            result.state.operations.erase(oldest);
            replacement=encodeRuntimeState(result.state);
        }
        boundary(RuntimeCrashBoundary::BeforeCommit);
        try { result.error=storage_->compareExchange(before.bytes,replacement); }
        catch(...) { result.error=RuntimeStateError::Unavailable; }
        if(result.error!=RuntimeStateError::None) { result.state=original; return; }
        boundary(RuntimeCrashBoundary::AfterCommit);
    });
    if(!allowed) return {RuntimeStateError::AdmissionDenied,{}};
    return result;
}
void RuntimeStateTransaction::boundary(RuntimeCrashBoundary boundary) const { if(hook_) hook_(boundary); }
std::vector<std::uint8_t> encodeRuntimeState(const RuntimeStateSnapshot& state) {
    try {
        if(!validRuntimeState(state)) return {};
        const auto payload=stateJson(state); const auto hash=digest(payload.dump());
        if(hash.empty()) return {};
        const auto text=Json{{"payload",payload},{"sha256",hash}}.dump();
        if(text.size()>MaximumRuntimeStateBytes) return {};
        return {text.begin(),text.end()};
    } catch(...) { return {}; }
}
RuntimeStateLoad decodeRuntimeState(std::span<const std::uint8_t> bytes) {
    try {
        if(bytes.empty() || bytes.size()>MaximumRuntimeStateBytes || !boundedDepth(bytes)) return {RuntimeStateError::Corrupt,{}};
        bool duplicate=false;
        std::vector<std::set<std::string>> objectKeys;
        const auto callback=[&](int,Json::parse_event_t event,Json& parsed) {
            if(event==Json::parse_event_t::object_start) objectKeys.emplace_back();
            else if(event==Json::parse_event_t::key) {
                if(objectKeys.empty() || !objectKeys.back().insert(parsed.get<std::string>()).second) duplicate=true;
            } else if(event==Json::parse_event_t::object_end) {
                if(objectKeys.empty()) duplicate=true; else objectKeys.pop_back();
            }
            return true;
        };
        const auto j=Json::parse(bytes.begin(),bytes.end(),callback,false);
        if(duplicate || j.is_discarded() || !keys(j,{"payload","sha256"}) || !j.at("sha256").is_string())
            return {RuntimeStateError::Corrupt,{}};
        const auto hash=digest(j.at("payload").dump());
        if(hash.size()!=64U || j.at("sha256").get<std::string>()!=hash) return {RuntimeStateError::Corrupt,{}};
        auto state=stateFrom(j.at("payload"));
        if(!validRuntimeState(state)) return {RuntimeStateError::Corrupt,{}};
        return {RuntimeStateError::None,std::move(state)};
    } catch(...) { return {RuntimeStateError::Corrupt,{}}; }
}
}
