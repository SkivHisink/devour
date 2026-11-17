pragma Singleton

import QtQuick

QtObject {
    readonly property bool mobilePlatform: Qt.platform.os === "android" || Qt.platform.os === "ios"

    // Android synthesizes hover while handling touch. Those events must not
    // open a tooltip over the section the person has just selected.
    readonly property bool hoverTooltipsEnabled: Qt.platform.os !== "android"

    readonly property color background: "#080D16"
    readonly property color surface: "#111A28"
    readonly property color surfaceElevated: "#19263A"
    readonly property color surfaceInteractive: "#22324A"
    readonly property color primary: "#55F6B3"
    readonly property color primaryStrong: "#20D994"
    readonly property color primaryPressed: "#18BA7D"
    readonly property color primaryMuted: "#163D34"
    readonly property color accent: "#7794FF"
    readonly property color warning: "#F9C86B"
    readonly property color danger: "#FF7A8A"
    readonly property color textPrimary: "#F3F7FC"
    readonly property color textSecondary: "#9AABC2"
    readonly property color outline: "#2A3A52"
    readonly property color outlineStrong: "#3B526F"

    readonly property int radiusSmall: 9
    readonly property int radiusMedium: 15
    readonly property int radiusLarge: 24
    readonly property int radiusXLarge: 32
    readonly property int spacingTiny: 4
    readonly property int spacingSmall: 8
    readonly property int spacingMedium: 16
    readonly property int spacingLarge: 28

    // Type scale. Sizes below 12 are deliberately absent: the previous 8-10px
    // labels were unreadable on high-DPI displays.
    readonly property int fontCaption: 12
    readonly property int fontBody: 13
    readonly property int fontLabel: 14
    readonly property int fontSubtitle: 17
    readonly property int fontTitle: 21
    readonly property int fontDisplay: 27

    readonly property real letterSpacingWide: 0.9

    // Minimum comfortable pointer/touch target.
    readonly property int controlHeight: 40
    readonly property int connectButtonSize: 184

    readonly property int durationFast: 120
    readonly property int durationMedium: 220

    // Semantic connection colors, so pages do not re-derive them per state.
    function stateColor(stateName) {
        if (stateName === "Online") {
            return primary
        }
        if (stateName === "Connecting" || stateName === "Selecting"
                || stateName === "Switching") {
            return accent
        }
        if (stateName === "Degraded" || stateName === "CoolingDown") {
            return warning
        }
        if (stateName === "OfflineProtected") {
            return danger
        }
        return textSecondary
    }
}
