#pragma once

#include <QJsonObject>
#include <QStringList>
#include <optional>

namespace devour::cli {

enum class FrontendMode { Automatic, Plain, Tui };
enum class SecretSource { None, Prompt, StandardInput, ProtectedFile };

// This object contains metadata only. A selector names a private input boundary;
// neither parser opens a file, reads stdin, prompts, nor retains secret bytes.
struct ParsedCommand {
    bool ok{false};
    QString commandId;
    QJsonObject parameters;
    FrontendMode mode{FrontendMode::Automatic};
    bool json{false};
    bool help{false};
    bool version{false};
    bool watch{false};
    bool confirmed{false};
    bool bare{false}; // no explicit subcommand, including a bare --json status
    bool nonInteractive{false};
    int timeoutSeconds{30};
    QString operationId;
    // Set by a reviewed console action, never by an argv option. The control
    // client preserves this fence across its preflight and the mutation send.
    std::optional<quint64> expectedRevision;
    std::optional<int> legacyHoldSeconds; // explicit diagnostic hold only, 0..600
    QString language;
    QString color{QStringLiteral("auto")};
    bool ascii{false};
    QString mouse{QStringLiteral("auto")};
    SecretSource secretSource{SecretSource::None};
    QString secretFile;
    QString errorCode;
    QString messageKey;

    bool accepted() const { return ok; }
};

// Arguments exclude argv[0]. Paths and typed metadata may appear in argv;
// credentials, activation material, invitations and connection URLs may not.
ParsedCommand parseCommandLine(const QStringList& arguments);

// Plain console commands use the frozen slash grammar. A leading slash is
// optional; quotes group literal metadata and never enable shell evaluation.
// No command history or transcript is created by this module.
ParsedCommand parseConsoleLine(const QString& line);

} // namespace devour::cli
