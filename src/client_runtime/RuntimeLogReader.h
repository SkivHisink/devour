#pragma once
#include "client_runtime/RuntimeCommandTypes.h"
#include <QByteArray>
#include <QtGlobal>

namespace devour::client_runtime {
inline constexpr qsizetype MaximumRuntimeLogEvents = 128;
inline constexpr qsizetype MaximumRuntimeLogExportBytes = 256 * 1024;
struct RuntimeLogCursor { quint64 generation{}, sequence{}; };
struct RuntimeLogReadResult {
    RuntimeCommandResult result;
    RuntimeLogCursor next;
    QByteArray jsonl;
};
// Reads only successful writes of this process's typed client diagnostic sink.
// No input path, file discovery, secret/raw text parser or agent-log access.
class RuntimeLogReader final {
public:
    [[nodiscard]] RuntimeLogReadResult read(RuntimeLogCursor cursor = {},
        qsizetype maximum = MaximumRuntimeLogEvents) const;
};
} // namespace devour::client_runtime
