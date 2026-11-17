#include "client_runtime/RuntimeCommandTypes.h"
namespace devour::client_runtime {
QString runtimeCommandStatusId(RuntimeCommandStatus status)
{
    switch(status) {
    case RuntimeCommandStatus::Completed:return "completed";
    case RuntimeCommandStatus::Pending:return "pending";
    case RuntimeCommandStatus::Rejected:return "rejected";
    case RuntimeCommandStatus::Unavailable:return "unavailable";
    case RuntimeCommandStatus::StaleRevision:return "stale_revision";
    case RuntimeCommandStatus::NotFound:return "not_found";
    case RuntimeCommandStatus::Busy:return "busy";
    case RuntimeCommandStatus::InvalidRequest:return "invalid_request";
    case RuntimeCommandStatus::OutcomeUnknown:return "outcome_unknown";
    case RuntimeCommandStatus::Superseded:return "superseded";
    case RuntimeCommandStatus::ConfirmationRequired:return "confirmation_required";
    }
    return "outcome_unknown";
}
QJsonObject runtimeCommandResultJson(const RuntimeCommandResult& r)
{ return {{"status",runtimeCommandStatusId(r.status)},{"reason",r.reason},{"source",r.source},
    {"revision",QString::number(r.revision)},{"payload",r.payload}}; }
}
