#pragma once

#include "agent/windows/WindowsForeignVpnClassifier.h"

#include <functional>
#include <span>

namespace devour::app {

// Win32 route rows and the interface queries used to project them into claims.
struct WindowsForeignVpnRouteSource {
    std::span<const MIB_IPFORWARD_ROW2> routes;
    std::function<NETIO_STATUS(MIB_IF_ROW2*)> getIfEntry;
    std::function<NETIO_STATUS(MIB_IPINTERFACE_ROW*)> getIpInterfaceEntry;
};

} // namespace devour::app
