#pragma once

#include "control/ClientSnapshot.h"

#include <QJsonObject>
#include <QStringList>
#include <QVector>

namespace devour::control {

enum class CommandEffect { LocalPresentation, ReadOnly, Mutation };
enum class ParameterType { Identifier, Text, Boolean, Integer, Choice, ProtectedPath };
enum class SecretInputPolicy { None, PrivateInput, ProtectedDestination };

struct CommandParameter {
    QString name;
    ParameterType type{ParameterType::Identifier};
    bool required{false};
    QStringList choices;
};

struct CommandDescriptor {
    QString id;              // stable, untranslated ASCII wire identifier
    QString cliPath;         // canonical one-shot grammar (no shell expansion)
    QString slashPath;       // local console grammar, without leading slash
    CommandEffect effect{CommandEffect::ReadOnly};
    Capability capability{Capability::Status};
    bool mayStartRuntime{false};
    bool confirmationRequired{false};
    bool priorityStopLane{false};
    SecretInputPolicy secretInput{SecretInputPolicy::None};
    QVector<CommandParameter> parameters;
    QString messageKey;      // translated by frontend; wire names never translated
};

// Phase B freezes grammar/metadata, not availability or an implementation promise.
// The daemon must validate actual capability/policy after descriptor validation.
const QVector<CommandDescriptor>& commandCatalog();
const CommandDescriptor* findCommand(const QString& id);
bool validateCommandParameters(const CommandDescriptor& descriptor,
    const QJsonObject& parameters, QString* invalidParameter = nullptr);
bool validateCommandCatalog(QString* failure = nullptr);

} // namespace devour::control

