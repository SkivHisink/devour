#include "agent/StageProfileJournal.h"

namespace devour::agent {

std::string_view stageProfileJournalErrorCode(
    const StageProfileJournalError error) noexcept
{
    switch (error) {
    case StageProfileJournalError::None:
        return "none";
    case StageProfileJournalError::NotFound:
        return "not_found";
    case StageProfileJournalError::InvalidRecord:
        return "invalid_record";
    case StageProfileJournalError::Conflict:
        return "conflict";
    case StageProfileJournalError::InvalidTransition:
        return "invalid_transition";
    case StageProfileJournalError::StorageFailure:
        return "storage_failure";
    }
    return "unknown";
}

} // namespace devour::agent
