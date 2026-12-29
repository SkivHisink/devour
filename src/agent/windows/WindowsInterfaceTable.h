#pragma once

#ifdef _WIN32

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2ipdef.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>

namespace devour::agent {

// GetIfTable2 and GetIfEntry2 also ask the adapter drivers for traffic
// counters. On a busy PC that takes seconds, and callers hold the WFP or the
// session lock meanwhile. These variants return the same identity, state and
// classification; only the In*/Out* counters stay zero, so a reader that needs
// traffic must keep GetIfEntry2. Free the table with FreeMibTable.
[[nodiscard]] inline DWORD readWindowsInterfaceTable(MIB_IF_TABLE2** const table) noexcept
{
    return static_cast<DWORD>(GetIfTable2Ex(MibIfTableNormalWithoutStatistics, table));
}

[[nodiscard]] inline DWORD readWindowsInterfaceRow(MIB_IF_ROW2* const row) noexcept
{
    return static_cast<DWORD>(GetIfEntry2Ex(MibIfEntryNormalWithoutStatistics, row));
}

} // namespace devour::agent

#endif
