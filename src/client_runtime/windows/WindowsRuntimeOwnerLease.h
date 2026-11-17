#pragma once

#include "client_runtime/RuntimeOwnerLease.h"

#ifdef _WIN32

namespace devour::client_runtime {

// No caller-selected principal, account directory or session namespace. Each
// acquisition reads this process's primary TokenUser and owns a Global mutex
// on a dedicated thread until the returned lease is destroyed.
class WindowsRuntimeOwnerLeaseProvider final : public RuntimeOwnerLeaseProvider {
public:
    [[nodiscard]] RuntimeOwnerAcquisition acquire() override;
};

} // namespace devour::client_runtime

#endif // _WIN32
