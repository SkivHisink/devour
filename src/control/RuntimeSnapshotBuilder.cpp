#include "control/RuntimeSnapshotBuilder.h"
namespace devour::control {
using namespace client_runtime;
QVector<Capability> RuntimeSnapshotBuilder::capabilities()
{ return {Capability::Status,Capability::Events,Capability::Connect,Capability::Disconnect,Capability::CancelOperation,
    Capability::Accounts,Capability::Activation,Capability::Recovery,Capability::KeyPool,Capability::KeyImport,
    Capability::KeyExport,Capability::Reconnect,Capability::RouteSelection,Capability::ProtocolSelection,
    Capability::Protection,Capability::ProtectionPause,Capability::ProtectionRelease,Capability::SplitSites,
    Capability::SplitApplications,Capability::PhysicalLan,Capability::LocalNetworks,Capability::Logs,
    Capability::Diagnostics,Capability::LanguagePreference}; }
PendingOperationSnapshot RuntimeSnapshotBuilder::operation(const RuntimeOperationRecord& record)
{
    PendingOperationSnapshot out;
    out.operationId=QString::fromStdString(record.token.operationId);
    out.command=record.token.kind==RuntimeOperationKind::Start ? "connect" :
        record.token.kind==RuntimeOperationKind::Cancel ? "operation.cancel" : "disconnect";
    switch(record.phase) {
    case RuntimeOperationPhase::Queued: out.state="queued"; break;
    case RuntimeOperationPhase::NativePending: out.state="running"; break;
    case RuntimeOperationPhase::Succeeded: out.state="completed"; break;
    case RuntimeOperationPhase::Failed: out.state="failed"; break;
    case RuntimeOperationPhase::Revoked: out.state="cancel_acknowledged"; break;
    case RuntimeOperationPhase::OutcomeUnknown: out.state="outcome_unknown"; break;
    }
    return out;
}
ClientSnapshot RuntimeSnapshotBuilder::build(const RuntimeStateSnapshot& state,const RuntimeSnapshotCoordinates& coordinates)
{
    if(!validRuntimeState(state)) return {};
    ClientSnapshot out;
    out.runtimeBootId=coordinates.bootId;out.sequence=coordinates.sequence;
    out.ownerEpoch=coordinates.ownerEpoch;out.revision=state.revision;
    out.runtimeRunning=true;out.connectionState=coordinates.connection;
    out.desiredConnected=state.desired.connected;
    out.route.entryId=QString::fromStdString(state.desired.binding.route);
    out.route.protocol=QString::fromStdString(state.desired.binding.protocol);
    // Protection, lifetime, counters and profile health remain explicitly unknown
    // until their typed services are provided in later rounds.
    const auto supported=capabilities();
    for(const auto capability:capabilityVocabulary()) out.capabilities.append({capability,supported.contains(capability),
        supported.contains(capability)?CapabilityReason::None:CapabilityReason::NotImplemented});
    for(const auto& record:state.operations) if(record.token.kind!=RuntimeOperationKind::Workflow) out.pendingOperations.append(operation(record));
    if(snapshotToJson(out).isEmpty()) return {};
    return out;
}
}
