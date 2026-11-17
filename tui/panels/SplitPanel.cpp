#include "tui/TuiTheme.h"
#include "tui/panels/Panels.h"
#include <QJsonArray>
namespace devour::tui {
QStringList splitLines(const control::ClientSnapshot&, const QJsonObject& policy) {
    const auto split = policy.value("split").toObject();
    QStringList rows{translated("Sites") + " / " + translated("Apps")};
    if (split.isEmpty()) rows << translated("No metadata available.");
    if (split.contains("reason")) rows << "[!] " + terminalText(split.value("reason").toString());
    if (split.contains("source")) rows << translated("Source") + ": " + terminalText(split.value("source").toString());
    if (split.contains("base_revision")) rows << translated("Base revision") + ": " + terminalText(split.value("base_revision").toString(),64);
    auto project = [&](const QJsonObject& value, const QString& title) {
        if (value.isEmpty()) return;
        rows << title + " / " + translated("Sites") + ": " + terminalText(value.value("sites_mode").toString())
                      + " / " + translated("Apps") + ": " + terminalText(value.value("apps_mode").toString());
        for (const auto* category : {"bypass_sites", "inverse_sites", "applications"})
            for (const auto& item : value.value(category).toArray()) {
                if (rows.size() >= 512) return;
                const auto entry = item.toObject();
                rows << "  " + terminalText(entry.value("id").toString(),48) + " " + terminalText(entry.value("value").toString(),160);
            }
    };
    project(split.value("current").toObject(),translated("Current"));
    project(split.value("sites_draft").toObject(),translated("Draft") + " / " + translated("Sites"));
    project(split.value("apps_draft").toObject(),translated("Draft") + " / " + translated("Apps"));
    rows << "" << "/split sites mode off|bypass|inverse" << "/split sites add SITE  /split sites remove ID"
         << "/split sites apply  /split sites discard" << "/split apps mode off|bypass|inverse"
         << "/split apps add PATH  /split apps remove ID" << "/split apps apply  /split apps discard"
         << translated("Changes need review.");
    return rows;
}
}
