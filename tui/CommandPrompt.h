#pragma once

#include "control/CommandCatalog.h"
#include "cli/CommandParser.h"
#include <QStringList>

namespace devour::tui {

enum class PromptStatus { Ready, Invalid, PrivateInput, ReviewRequired };
struct ParsedCommand {
    PromptStatus status{PromptStatus::Invalid};
    QString commandId;
    QJsonObject parameters;
    QString errorCode;
    bool local{false};
    bool confirmationRequired{false};
    bool draftSelection{false};
    cli::ParsedCommand canonical;
    bool accepted() const { return status == PromptStatus::Ready || status == PromptStatus::PrivateInput; }
};

// No shell grammar, secret-valued arguments, persistent transcript or history file.
class CommandPrompt {
public:
    static ParsedCommand parse(const QString& input);
    ParsedCommand submit(const QString& input);
    const QStringList& history() const { return history_; }
    void clearHistory() { history_.clear(); }
    static bool looksSensitive(const QString& input);
    static QStringList tokens(const QString& input, bool* valid = nullptr);
private:
    QStringList history_;
};

} // namespace devour::tui
