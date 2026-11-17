#pragma once

#include "control/CommandCatalog.h"

namespace devour::tui {

struct CompletionItem {
    QString replacement; // Complete prompt; choosing never dispatches it.
    QString id;
    QString label;
    bool available{true};
    QString reason;
    bool stale{false};
    int schemaVersion{control::ClientSnapshotSchema};
    quint64 revision{0};
};

class CompletionModel {
public:
    static QVector<CompletionItem> complete(const QString& input,
        const control::ClientSnapshot& snapshot, int columns = 80);
};

} // namespace devour::tui
