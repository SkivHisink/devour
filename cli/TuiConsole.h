#pragma once
#include "cli/CommandParser.h"
#include "cli/ControlClient.h"

namespace devour::cli {
// Terminal frontend only. Creates neither a runtime owner nor a daemon launcher.
int runProductConsole(const ParsedCommand&, ControlClientOptions);
}
