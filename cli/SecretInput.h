#pragma once

#include "control/ControlProtocol.h"

#include <QString>

class QIODevice;

namespace devour::cli {

enum class SecretInputSource { Prompt, Stdin, ProtectedFile };

struct SecretInputOptions {
    SecretInputSource source{SecretInputSource::Prompt};
    QString path;
    QString prompt{QStringLiteral("Private input: ")};
};

struct SecretInputResult {
    control::SensitiveInput input;
    control::ControlError error{control::ControlError::None};
    // Constant identifier only: never an OS error, path, or input excerpt.
    QString errorId;
    bool ok() const { return error == control::ControlError::None; }
};

// Checks the existing stdin terminal; never opens a console or /dev/tty.
bool terminalInputAvailable();

// No argv/environment source exists. Prompt requires a terminal and restores
// native input mode on every ordinary return, including cancellation/failure.
// Stdin is consumed only when explicitly selected and redirected; a terminal
// requires Prompt so it cannot bypass echo suppression. File validation and reading
// use the same native handle, after ownership/permissions/type/link checks.
SecretInputResult readSecretInput(const SecretInputOptions& options);

// The same bounded UTF-8 reader for already-authorized devices and test fixtures.
// This function does not establish a device's provenance or permissions.
SecretInputResult readSecretStream(QIODevice& device);

} // namespace devour::cli
