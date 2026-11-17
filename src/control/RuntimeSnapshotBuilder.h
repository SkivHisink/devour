#pragma once
#include "control/ClientSnapshot.h"
#include "client_runtime/OperationAdmission.h"

namespace devour::control {

// Only typed, bounded metadata crosses the frontend boundary. No runtime object,
// profile body, receipt, diagnostic text, or storage document is serialized.
struct RuntimeSnapshotCoordinates {
    QString bootId;
    quint64 sequence{}, ownerEpoch{};
    ConnectionState connection{ConnectionState::Unknown};
};
class RuntimeSnapshotBuilder final {
public:
    [[nodiscard]] static ClientSnapshot build(const client_runtime::RuntimeStateSnapshot&,
        const RuntimeSnapshotCoordinates&);
    [[nodiscard]] static PendingOperationSnapshot operation(const client_runtime::RuntimeOperationRecord&);
    [[nodiscard]] static QVector<Capability> capabilities();
};
} // namespace devour::control
