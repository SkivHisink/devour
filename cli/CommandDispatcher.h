#pragma once
#include "cli/CommandParser.h"
#include "cli/ControlClient.h"
namespace devour::cli {
QString commandHelp(const QString& command={},bool console=false);
class CommandDispatcher {
public:
 explicit CommandDispatcher(ControlClientOptions options={});
 QJsonObject dispatch(const ParsedCommand&);
 QJsonObject watchSnapshot();
 QJsonObject logPage();
private: ControlClient client_;
};
}
