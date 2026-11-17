#include "app/ClientLifecycleComposition.h"

#if defined(_WIN32) || defined(__APPLE__) || \
    (defined(__linux__) && !defined(__ANDROID__))
#error "ClientLifecycleCompositionUnavailable.cpp is for targets without a native composition"
#endif

namespace devour::app {

ClientLifecycleRuntimeFactory makeClientLifecycleRuntimeFactory()
{
    return {};
}

LocalAgentVpnAgentFactory makeLocalAgentVpnAgentFactory()
{
    return {};
}

FailoverPersistenceRuntimeFactory
makeFailoverPersistenceRuntimeFactory()
{
    return {};
}

} // namespace devour::app
