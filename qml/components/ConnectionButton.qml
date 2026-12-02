import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Shapes
import Devour

AppButton {
    id: control

    property bool protectedConnection: false
    property bool busy: false
    property bool retryAvailable: false
    property bool startAvailable: true
    property string unavailableLabel: ""
    // Mobile still accepts a tap when admission is unavailable so the native
    // controller can refresh local readiness or explain the refusal.
    property bool allowUnavailablePress: false

    // A connection attempt is running and can be abandoned: the button stays
    // pressable while busy and offers to cancel instead of asking to wait.
    property bool cancelAvailable: false

    // Stop was pressed and is running: say so and take no further press, so
    // a repeated click can never land on a fresh Start.
    property bool stopping: false

    // No credentials yet. The button still works, but it opens activation
    // rather than pretending a connection could be started.
    property bool activationRequired: false

    // Activation was started and not finished. Same action, different word: the
    // user has nothing left to type, so inviting them to "activate" would read
    // as a request for a key they have already handed over.
    property bool recoveryRequired: false

    readonly property color faceColor: down
        ? Theme.primaryPressed
        : activationRequired
          ? Theme.warning
          : protectedConnection
            ? Theme.accent
            : Theme.primary

    implicitWidth: Theme.connectButtonSize
    implicitHeight: Theme.connectButtonSize
    enabled: !stopping && ((busy && cancelAvailable)
             || (!busy && (startAvailable || allowUnavailablePress || protectedConnection
                           || retryAvailable || activationRequired
                           || recoveryRequired)))
    hoverEnabled: true
    padding: 0
    scale: down ? 0.965 : hovered ? 1.025 : 1.0

    Accessible.name: stopping
        ? qsTr("Stopping VPN")
        : busy && cancelAvailable
        ? qsTr("Cancel connection")
        : recoveryRequired
        ? qsTr("Finish activation")
        : activationRequired
        ? qsTr("Enter access key")
        : protectedConnection
          ? qsTr("Stop VPN")
          : retryAvailable
            ? qsTr("Retry connection")
          : busy
            ? qsTr("Starting VPN")
          : !startAvailable
            ? qsTr("VPN runtime unavailable")
            : qsTr("Start VPN")

    Behavior on scale {
        NumberAnimation {
            duration: Theme.durationFast
            easing.type: Easing.OutCubic
        }
    }

    contentItem: Item {
        implicitWidth: control.implicitWidth
        implicitHeight: control.implicitHeight

        Column {
            anchors.centerIn: parent
            spacing: Theme.spacingSmall

            // Power glyph. Drawn with Shape rather than Canvas so it scales
            // with the button instead of being pinned to fixed pixel
            // coordinates.
            Item {
                id: glyph

                readonly property real extent: Math.round(
                    control.implicitWidth * 0.28)
                readonly property real stroke: Math.max(
                    3, Math.round(extent * 0.1))

                width: extent
                height: extent
                anchors.horizontalCenter: parent.horizontalCenter
                visible: !control.busy && !control.stopping

                Shape {
                    anchors.fill: parent
                    preferredRendererType: Shape.CurveRenderer

                    ShapePath {
                        strokeColor: Theme.background
                        strokeWidth: glyph.stroke
                        capStyle: ShapePath.RoundCap
                        fillColor: "transparent"

                        PathAngleArc {
                            centerX: glyph.extent / 2
                            centerY: glyph.extent * 0.54
                            radiusX: glyph.extent * 0.33
                            radiusY: glyph.extent * 0.33
                            startAngle: -49
                            sweepAngle: 278
                        }
                    }

                    ShapePath {
                        strokeColor: Theme.background
                        strokeWidth: glyph.stroke
                        capStyle: ShapePath.RoundCap
                        fillColor: "transparent"
                        startX: glyph.extent / 2
                        startY: glyph.extent * 0.11

                        PathLine {
                            x: glyph.extent / 2
                            y: glyph.extent * 0.48
                        }
                    }
                }
            }

            BusyIndicator {
                width: glyph.extent
                height: glyph.extent
                anchors.horizontalCenter: parent.horizontalCenter
                visible: control.busy || control.stopping
                running: visible
                // Basic BusyIndicator renders from palette.dark on both the
                // Qt 6.8 compatibility floor and the pinned Qt 6.11 build.
                palette.dark: Theme.background
            }

            Text {
                anchors.horizontalCenter: parent.horizontalCenter
                text: control.stopping
                    ? qsTr("STOPPING")
                    : control.busy
                    ? (control.cancelAvailable ? qsTr("CANCEL") : qsTr("WORKING"))
                    : control.recoveryRequired
                      ? qsTr("FINISH")
                      : control.activationRequired
                      ? qsTr("ACTIVATE")
                      : control.protectedConnection
                        ? qsTr("STOP")
                        : control.retryAvailable
                          ? qsTr("RETRY")
                        : !control.startAvailable
                          ? (control.unavailableLabel || qsTr("UNAVAILABLE"))
                        : qsTr("START")
                color: Theme.background
                font.pixelSize: Theme.fontLabel
                font.bold: true
                font.letterSpacing: 1.4
            }
        }
    }

    background: Item {
        // Two concentric halos. They extend past the button bounds, so the
        // caller must leave at least 12px of margin around it.
        Rectangle {
            anchors.centerIn: parent
            width: parent.width + 24
            height: width
            radius: width / 2
            color: Qt.alpha(control.faceColor, control.hovered ? 0.08 : 0.04)
            border.width: 1
            border.color: Qt.alpha(
                control.faceColor, control.hovered ? 0.48 : 0.18)

            Behavior on border.color {
                ColorAnimation {
                    duration: Theme.durationMedium
                }
            }
        }

        Rectangle {
            anchors.centerIn: parent
            width: parent.width + 12
            height: width
            radius: width / 2
            color: Qt.alpha(control.faceColor, control.hovered ? 0.10 : 0.055)
            border.width: 1
            border.color: Qt.alpha(control.faceColor, 0.24)
        }

        Rectangle {
            anchors.centerIn: parent
            width: parent.width
            height: width
            radius: width / 2
            color: control.faceColor
            border.width: control.visualFocus ? 4 : 1
            border.color: control.visualFocus
                ? Theme.textPrimary
                : Qt.alpha(Theme.textPrimary, 0.26)

            Behavior on color {
                ColorAnimation {
                    duration: Theme.durationMedium
                }
            }

            Rectangle {
                anchors.fill: parent
                anchors.margins: 9
                radius: width / 2
                color: "transparent"
                border.width: 1
                border.color: Qt.alpha(Theme.background, 0.22)
            }
        }
    }
}
