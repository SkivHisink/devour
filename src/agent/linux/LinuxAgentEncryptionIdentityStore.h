#pragma once

#include "agent/AgentEncryptionIdentity.h"
#include "agent/linux/LinuxSealedRuntimeJournal.h"

#include <memory>
#include <mutex>

namespace devour::agent {

class LinuxAgentEncryptionIdentityStore final {
public:
    LinuxAgentEncryptionIdentityStore(
        std::shared_ptr<ILinuxSealedRecordStore> store,
        profile::SecretBytes key);

    [[nodiscard]] AgentEncryptionIdentityLoad loadOrCreate();

private:
    std::shared_ptr<ILinuxSealedRecordStore> store_;
    profile::SecretBytes key_;
    std::mutex mutex_;
};

} // namespace devour::agent
