import QtQuick
import QtQuick.Shapes
import Devour

// Small line icons for navigation (tab bar, settings rows, page headers).
//
// Drawn as stroked paths on a 24x24 grid instead of font glyphs: symbol
// glyphs are not guaranteed to exist in the platform font, and a missing
// glyph in a navigation control leaves the user with an empty box.
Item {
    id: icon

    property string name: ""
    property color color: Theme.textPrimary
    property real strokeWidth: 1.8

    readonly property string pathData: {
        switch (icon.name) {
        case "home":
            return "M3 10.5 L12 3 L21 10.5 M5.5 8.6 V20 H18.5 V8.6 "
                + "M10 20 V14.5 H14 V20"
        case "settings":
            // An eight-tooth gear with its hub.
            return "M19.27 9.78 L22.06 10.32 L22.06 13.68 L19.27 14.22 "
                + "A7.6 7.6 0 0 1 18.71 15.57 L20.30 17.92 L17.92 20.30 "
                + "L15.57 18.71 A7.6 7.6 0 0 1 14.22 19.27 L13.68 22.06 "
                + "L10.32 22.06 L9.78 19.27 A7.6 7.6 0 0 1 8.43 18.71 "
                + "L6.08 20.30 L3.70 17.92 L5.29 15.57 A7.6 7.6 0 0 1 4.73 14.22 "
                + "L1.94 13.68 L1.94 10.32 L4.73 9.78 A7.6 7.6 0 0 1 5.29 8.43 "
                + "L3.70 6.08 L6.08 3.70 L8.43 5.29 A7.6 7.6 0 0 1 9.78 4.73 "
                + "L10.32 1.94 L13.68 1.94 L14.22 4.73 A7.6 7.6 0 0 1 15.57 5.29 "
                + "L17.92 3.70 L20.30 6.08 L18.71 8.43 A7.6 7.6 0 0 1 19.27 9.78 Z "
                + "M12 8.6 A3.4 3.4 0 1 1 12 15.4 A3.4 3.4 0 1 1 12 8.6 Z"
        case "plus":
            return "M12 4.5 V19.5 M4.5 12 H19.5"
        case "more":
            // Three dots: "more actions" for a row.
            return "M3.7 12 A1.3 1.3 0 1 1 6.3 12 A1.3 1.3 0 1 1 3.7 12 Z "
                + "M10.7 12 A1.3 1.3 0 1 1 13.3 12 A1.3 1.3 0 1 1 10.7 12 Z "
                + "M17.7 12 A1.3 1.3 0 1 1 20.3 12 A1.3 1.3 0 1 1 17.7 12 Z"
        case "sliders":
            return "M4 7 H13.5 M18.5 7 H20 M4 17 H5.5 M10.5 17 H20 "
                + "M16 4.5 A2.5 2.5 0 1 1 16 9.5 A2.5 2.5 0 1 1 16 4.5 Z "
                + "M8 14.5 A2.5 2.5 0 1 1 8 19.5 A2.5 2.5 0 1 1 8 14.5 Z"
        case "application":
            // A window with its title bar.
            return "M3.5 5 H20.5 V19 H3.5 Z M3.5 9 H20.5 M6.5 7 H7 M9 7 H9.5"
        case "pin":
            return "M12 21 C12 21 5 14.5 5 9.5 A7 7 0 0 1 19 9.5 "
                + "C19 14.5 12 21 12 21 Z M12 7 A2.5 2.5 0 1 1 12 12 "
                + "A2.5 2.5 0 1 1 12 7 Z"
        case "servers":
            return "M3.5 4 H20.5 V10 H3.5 Z M3.5 14 H20.5 V20 H3.5 Z "
                + "M7 7 H9.5 M7 17 H9.5"
        case "globe":
            return "M12 3 A9 9 0 1 1 12 21 A9 9 0 1 1 12 3 Z M3 12 H21 "
                + "M12 3 C15 5.8 15 18.2 12 21 M12 3 C9 5.8 9 18.2 12 21"
        case "key":
            return "M7.5 16.5 A4.5 4.5 0 1 1 7.5 7.5 A4.5 4.5 0 1 1 7.5 16.5 Z "
                + "M12 12 H21 M17.5 12 V15 M20.5 12 V14.5"
        case "paste":
            return "M8.5 5 H5.5 V21 H18.5 V5 H15.5 M8.5 3 H15.5 V7 H8.5 Z "
                + "M9 11 H15 M9 15 H15"
        case "close":
            return "M6 6 L18 18 M18 6 L6 18"
        case "search":
            return "M15 15 L20 20 M17 10.5 A6.5 6.5 0 1 1 4 10.5 A6.5 6.5 0 1 1 17 10.5 Z"
        case "info":
            return "M12 3 A9 9 0 1 1 12 21 A9 9 0 1 1 12 3 Z "
                + "M12 11 V16.5 M12 7.6 V8"
        case "power":
            return "M12 3 V11.5 M6.7 7.7 A7.5 7.5 0 1 0 17.3 7.7"
        case "back":
            return "M19 12 H5 M11 6 L5 12 L11 18"
        case "chevron":
            return "M9.5 6 L15.5 12 L9.5 18"
        case "check":
            return "M5 12.5 L10 17.5 L19 7"
        case "trash":
            // A bin with its lid: "remove the data", not "turn off".
            return "M4.5 6.5 H19.5 M9.5 6.5 V4 H14.5 V6.5 "
                + "M6.5 6.5 L7.5 20 H16.5 L17.5 6.5 M10.3 10.5 V16.5 M13.7 10.5 V16.5"
        case "refresh":
            // A circular arrow, open at the top right.
            return "M19.5 12 A7.5 7.5 0 1 1 17.3 6.7 M17.6 3 V7 H13.6"
        case "lock":
            return "M6 10.5 H18 V20 H6 Z M8.5 10.5 V7.5 A3.5 3.5 0 0 1 15.5 7.5 V10.5 "
                + "M12 14 V16.5"
        default:
            return ""
        }
    }

    implicitWidth: 24
    implicitHeight: 24

    Shape {
        width: 24
        height: 24
        anchors.centerIn: parent
        scale: Math.min(icon.width, icon.height) / 24
        preferredRendererType: Shape.CurveRenderer

        ShapePath {
            strokeColor: icon.color
            strokeWidth: icon.strokeWidth
            fillColor: "transparent"
            capStyle: ShapePath.RoundCap
            joinStyle: ShapePath.RoundJoin

            PathSvg {
                path: icon.pathData
            }
        }
    }
}
