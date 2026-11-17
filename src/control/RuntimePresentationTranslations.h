#pragma once

#include <QJsonObject>

namespace devour::control {

// Add only compiled translation recipes for known presentation leaves. Dynamic
// operator labels remain literal arguments, never translation source strings.
QJsonObject attachPresentationTranslations(const QJsonObject& validatedPresentation);

// Accept bounded id/argument trees only; paths must name existing allowlisted
// QString leaves in the already-redacted presentation. No wire context/source.
bool redactPresentationTranslations(const QJsonObject& rawRecipes,
    const QJsonObject& validatedPresentation, QJsonObject* recipes);

// Render validated recipes through the current frontend QCore translator.
// This changes presentation only and never shared language/storage state.
QJsonObject renderPresentationTranslations(const QJsonObject& validatedPresentation);

} // namespace devour::control
