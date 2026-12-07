#pragma once

#include <QLocalServer>

namespace devour::app {

class ApplicationController;
class ModManager;

class AgentMcp final : public QLocalServer {
public:
    AgentMcp(const QString& guiScope, ModManager& mods, const ApplicationController& application);
};

int runAgentMcp(const QString& guiScope, const QString& version);

} // namespace devour::app
