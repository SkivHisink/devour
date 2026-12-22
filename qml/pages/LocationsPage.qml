pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import Devour

// Where the traffic leaves the VPN: one row per exit the operator offers this
// device - a radio mark, the country and city, and the country's flag.
// Switching happens on the server and keeps the connection up. The route's
// settings (protocol, adaptive routing, entry points) sit above the list.
Page {
    id: page

    required property RouteSettings routeSettings
    readonly property var applicationController:
        routeSettings.applicationController

    signal backRequested()
    signal serversRequested()
    signal connectionSettingsRequested()

    readonly property var subscription: applicationController
        ? applicationController.subscription
        : ({ "available": false })

    // With an operator-offered choice, its options; otherwise the single
    // region of the signed profile, shown checked and fixed.
    readonly property var rows: {
        if (routeSettings.exitChoiceAvailable) {
            return routeSettings.deviceExits.options
        }
        return routeSettings.profileExitRegion.length > 0
            ? [{
                "code": routeSettings.profileExitRegion,
                "region": routeSettings.profileExitRegion,
                "label": ""
            }]
            : []
    }

    function isCurrent(code) {
        return routeSettings.exitChoiceAvailable
            ? routeSettings.currentExitOption !== null && code === routeSettings.currentExitOption.code
            : true
    }

    // One row per country. A country with several locations (Russia: Moscow
    // and Novosibirsk) is a row of its own that unfolds into its cities; the
    // others stay single rows exactly as before.
    property string expandedRegion: ""
    readonly property var displayRows: {
        const groups = []
        const byRegion = {}
        for (let index = 0; index < rows.length; ++index) {
            const option = rows[index]
            if (byRegion[option.region] === undefined) {
                byRegion[option.region] = groups.length
                groups.push({ "region": option.region, "options": [] })
            }
            groups[byRegion[option.region]].options.push(option)
        }
        const result = []
        for (const group of groups) {
            if (group.options.length === 1) {
                result.push(Object.assign({ "kind": "option" }, group.options[0]))
                continue
            }
            let currentOption = null
            for (const option of group.options) {
                if (isCurrent(option.code)) {
                    currentOption = option
                }
            }
            result.push({
                "kind": "group",
                "code": "group_" + group.region,
                "region": group.region,
                "label": "",
                "count": group.options.length,
                "currentLabel": currentOption ? (currentOption.label || "") : "",
                "description": currentOption ? (currentOption.description || "") : "",
                "anyCurrent": currentOption !== null,
                "locked": group.options.every(function (option) { return option.locked === true })
            })
            if (expandedRegion === group.region) {
                for (const option of group.options) {
                    result.push(Object.assign({ "kind": "option", "child": true }, option))
                }
            }
        }
        return result
    }

    // The location the user just picked, while the server moves the peers
    // there: its own row spins and says so, not the one being left.
    // The controller keeps the target while the switch runs, so a re-opened
    // page still marks the right row; the local pick covers the first frame.
    property string localPendingCode: ""
    readonly property string sharedPendingCode: routeSettings.deviceExits.pendingCode
        ? String(routeSettings.deviceExits.pendingCode) : ""
    readonly property string pendingCode: sharedPendingCode.length > 0
        ? sharedPendingCode : localPendingCode
    readonly property bool exitsBusy: routeSettings.deviceExits.busy === true
    readonly property bool switching: pendingCode.length > 0 && exitsBusy
    onExitsBusyChanged: {
        if (!exitsBusy) {
            localPendingCode = ""
        }
    }

    background: Rectangle {
        color: Theme.background
    }

    header: PageHeader {
        title: page.subscription.available === true
            && (page.subscription.title || "").length > 0
            ? page.subscription.title
            : qsTr("Exit points")
        subtitle: qsTr("Where your traffic leaves the VPN")
        onBackClicked: page.backRequested()
    }

    ScrollView {
        id: scroll

        anchors.fill: parent
        clip: true
        contentWidth: availableWidth
        ScrollBar.horizontal.policy: ScrollBar.AlwaysOff

        ColumnLayout {
            width: scroll.availableWidth
            spacing: 0

            Label {
                objectName: "locationsStatus"

                Layout.fillWidth: true
                Layout.leftMargin: Theme.spacingLarge
                Layout.rightMargin: Theme.spacingLarge
                Layout.bottomMargin: Theme.spacingSmall
                visible: text.length > 0
                text: {
                    if (page.routeSettings.deviceExits.refreshing && !page.routeSettings.exitChoiceAvailable)
                        return qsTr("Loading exit points…")
                    if (page.routeSettings.exitBlocked && !page.routeSettings.exitChoiceAvailable)
                        return page.routeSettings.exitBlockedText
                    if (page.rows.length === 0) {
                        if (page.routeSettings.ownServersOnly)
                            return qsTr("The saved server handles both entry and exit.")
                        if (page.applicationController && page.applicationController.clientProfileReady)
                            return qsTr("The exit list is unavailable for this profile.")
                        return qsTr("Available after you activate a key")
                    }
                    if (!page.routeSettings.exitChoiceAvailable) {
                        return qsTr("The exit list is unavailable. Showing the region from your profile.")
                    }
                    if (page.routeSettings.deviceExits.busy) {
                        return page.routeSettings.exitSwitchBusyText + " "
                            + qsTr("The connection comes back by itself when the switch finishes.")
                    }
                    if (page.routeSettings.choosingExit)
                        return qsTr("Measuring the exit points…")
                    if (page.routeSettings.deviceExits.error
                            && page.routeSettings.deviceExits.error.length > 0) {
                        return page.routeSettings.exitSwitchFailureText
                    }
                    if (page.routeSettings.exitBlocked) return page.routeSettings.exitBlockedText
                    if (page.routeSettings.exitReplacementText.length > 0)
                        return page.routeSettings.exitReplacementText
                    if (page.routeSettings.planFixesExit)
                        return qsTr("Automatic - set by your plan")
                    switch (page.routeSettings.deviceExits.source) {
                    case "cache": return qsTr("Showing the last downloaded exit list.")
                    case "entry": return qsTr("The current entry server provided this exit list.")
                    default: return page.rows.length === 1
                        ? qsTr("Your provider returned one exit point for this device.") : ""
                    }
                }
                color: page.routeSettings.deviceExits.error
                    && page.routeSettings.deviceExits.error.length > 0
                    ? Theme.danger
                    : page.routeSettings.exitBlocked ? Theme.warning : Theme.textSecondary
                font.pixelSize: Theme.fontCaption
                wrapMode: Text.WordWrap
            }

            // The route's settings sit right here, above the exits they
            // apply to, instead of on a settings page behind a gear.
            Label {
                Layout.fillWidth: true
                Layout.leftMargin: Theme.spacingLarge
                Layout.rightMargin: Theme.spacingLarge
                Layout.bottomMargin: Theme.spacingSmall
                visible: page.rows.length > 0
                text: qsTr("CONNECTION")
                color: Theme.textSecondary
                font.pixelSize: Theme.fontCaption
                font.bold: true
                font.letterSpacing: Theme.letterSpacingWide
            }

            RouteProtocolSettings {
                Layout.fillWidth: true
                Layout.leftMargin: Theme.spacingLarge
                Layout.rightMargin: Theme.spacingLarge
                visible: page.rows.length > 0
                routeSettings: page.routeSettings
            }

            NavigationRow {
                objectName: "locationsServersRow"

                Layout.fillWidth: true
                Layout.topMargin: Theme.spacingSmall
                iconName: "servers"
                text: qsTr("Entry points")
                value: page.routeSettings.entryStatusText
                onClicked: page.serversRequested()
            }

            // The page title is usually the plan's name, so the list says
            // itself what it holds.
            Label {
                Layout.fillWidth: true
                Layout.leftMargin: Theme.spacingLarge
                Layout.rightMargin: Theme.spacingLarge
                Layout.topMargin: Theme.spacingLarge
                Layout.bottomMargin: Theme.spacingTiny
                visible: page.displayRows.length > 0
                text: qsTr("Exit points (%1)").arg(page.rows.length)
                color: Theme.textSecondary
                font.pixelSize: Theme.fontCaption
                font.bold: true
                font.letterSpacing: Theme.letterSpacingWide
            }

            ExitModeChoice {
                objectName: "exitModeChoice"
                Layout.fillWidth: true
                Layout.leftMargin: Theme.spacingLarge
                Layout.rightMargin: Theme.spacingLarge
                Layout.bottomMargin: Theme.spacingSmall
                visible: page.routeSettings.exitModeAvailable
                routeSettings: page.routeSettings
            }

            Repeater {
                model: page.displayRows

                delegate: AbstractButton {
                    id: row

                    required property var modelData
                    required property int index

                    readonly property bool group: modelData.kind === "group"
                    readonly property bool child: modelData.child === true
                    readonly property bool expanded: group
                        && page.expandedRegion === modelData.region
                    readonly property bool current: group
                        ? modelData.anyCurrent === true
                        : page.isCurrent(modelData.code)
                    readonly property bool pending: page.switching
                        && (group
                            ? page.pendingCode.length > 0
                                && page.rows.some(function (option) {
                                    return option.code === page.pendingCode
                                        && option.region === modelData.region
                                })
                            : page.pendingCode === modelData.code)
                    // On the list, not on this plan: shown so the user knows it
                    // exists, never selectable here.
                    readonly property bool locked: modelData.locked === true
                    readonly property string country: {
                        const revision = page.applicationController.translationRevision || 0
                        return page.applicationController.countryName(modelData.region)
                    }
                    // The city; nothing when the operator's label is just the
                    // country again (in English or in the UI language).
                    readonly property string place: group
                        ? [modelData.currentLabel || "", qsTr("Cities: %1").arg(modelData.count)]
                            .filter(Boolean).join(" · ")
                        : child
                        ? ""
                        : (modelData.label || "").length > 0
                            && modelData.label !== country
                            && modelData.label !== page.applicationController.countryName(
                                modelData.region, false)
                        ? modelData.label
                        : ""
                    // Reached through only some of this device's entries: the
                    // app then connects through those alone.
                    readonly property string reach: pending
                        ? qsTr("Switching the exit point...")
                        : locked
                        ? qsTr("Not included in your plan")
                        : page.routeSettings.exitMode === "required" && modelData.exact === false
                        ? qsTr("Cannot be the required exit point")
                        : modelData.compatible === false
                        ? page.routeSettings.exitRouteConflictText
                        : modelData.limited === true
                        ? qsTr("Through %1 of %2 entry points")
                            .arg(modelData.entryCount)
                            .arg(page.routeSettings.deviceExits.planEntryCount)
                        : ""
                    readonly property string flag:
                        page.applicationController.flagSource(modelData.region)

                    objectName: "location_" + modelData.code
                    Layout.fillWidth: true
                    implicitHeight: Theme.mobilePlatform || (modelData.description || "").length > 0
                        ? Math.max(child ? 60 : 72, locationContent.implicitHeight + Theme.spacingSmall * 2)
                        : (child ? 60 : 72)
                    leftPadding: child ? Theme.spacingLarge * 3 : Theme.spacingLarge
                    rightPadding: Theme.spacingLarge
                    enabled: group || (!locked && modelData.compatible !== false
                        && (current || page.routeSettings.exitSwitchEnabled))
                    hoverEnabled: true
                    // A city row is named by its city; the country is its parent.
                    text: child && (modelData.label || "").length > 0
                        ? modelData.label
                        : country.length > 0
                        ? country
                        : (modelData.label || modelData.code.toUpperCase())
                    Accessible.role: group ? Accessible.Button : Accessible.RadioButton
                    Accessible.checkable: !group
                    Accessible.checked: current
                    Accessible.name: [text, place, reach].filter(
                        function (part) { return part.length > 0 }).join(", ")
                    Accessible.description: modelData.description || ""
                    onClicked: {
                        if (group) {
                            page.expandedRegion = expanded ? "" : modelData.region
                            return
                        }
                        if (current) {
                            // Picking the automatic exit by hand keeps it.
                            if (page.routeSettings.exitMode === "automatic")
                                page.routeSettings.setExitMode("preferred")
                        } else if (!page.switching) {
                            page.localPendingCode = modelData.code
                            page.routeSettings.selectExit(modelData.code)
                        }
                    }

                    background: Rectangle {
                        color: row.down
                            ? Theme.surfaceInteractive
                            : row.hovered && row.enabled && !row.current
                              ? Theme.surface
                              : "transparent"

                        Rectangle {
                            anchors.left: parent.left
                            anchors.right: parent.right
                            anchors.bottom: parent.bottom
                            anchors.leftMargin: row.leftPadding
                            anchors.rightMargin: row.rightPadding
                            height: 1
                            color: Theme.outline
                        }
                    }

                    contentItem: RowLayout {
                        id: locationContent
                        spacing: Theme.spacingMedium + Theme.spacingSmall
                        opacity: row.enabled ? 1.0 : 0.55

                        // A lock instead of the radio mark for a locked exit.
                        AppIcon {
                            Layout.preferredWidth: 28
                            Layout.preferredHeight: 28
                            visible: row.locked
                            name: "lock"
                            color: Theme.textSecondary
                        }

                        // Radio mark.
                        Rectangle {
                            visible: !row.locked
                            implicitWidth: 28
                            implicitHeight: 28
                            radius: 14
                            color: "transparent"
                            border.width: 2
                            border.color: row.current
                                ? Theme.primary
                                : Theme.outlineStrong

                            Rectangle {
                                anchors.centerIn: parent
                                width: 14
                                height: 14
                                radius: 7
                                visible: row.current
                                color: Theme.primary
                            }

                            BusyIndicator {
                                anchors.centerIn: parent
                                width: 34
                                height: 34
                                visible: row.pending
                                running: visible
                            }
                        }

                        ColumnLayout {
                            Layout.fillWidth: true
                            spacing: 2

                            Label {
                                objectName: "exitServerName"
                                Layout.fillWidth: true
                                text: row.text
                                color: Theme.textPrimary
                                font.pixelSize: Theme.fontSubtitle
                                wrapMode: Text.Wrap
                            }

                            Label {
                                objectName: "exitServerDescription"
                                Layout.fillWidth: true
                                Layout.minimumWidth: 0
                                visible: text.length > 0
                                text: row.modelData.description || ""
                                textFormat: Text.PlainText
                                color: Theme.textSecondary
                                font.pixelSize: Theme.fontCaption
                                elide: Text.ElideRight
                            }

                            Label {
                                Layout.fillWidth: true
                                visible: text.length > 0
                                text: [row.place, row.reach].filter(
                                    function (part) { return part.length > 0 }).join(" · ")
                                color: Theme.textSecondary
                                font.pixelSize: Theme.fontCaption
                                wrapMode: Text.WordWrap
                            }
                        }

                        // The plain rectangular flag, or the region code where
                        // none is bundled. City rows sit under their country's
                        // flag and carry none of their own.
                        Image {
                            Layout.preferredWidth: 38
                            Layout.preferredHeight: 24
                            Layout.fillWidth: false
                            Layout.fillHeight: false
                            visible: row.flag.length > 0 && !row.child
                            source: row.flag
                            fillMode: Image.Stretch
                            smooth: true
                            mipmap: true
                        }

                        Label {
                            visible: row.flag.length === 0 && !row.child
                            text: row.modelData.region.toUpperCase()
                            color: Theme.textSecondary
                            font.pixelSize: Theme.fontCaption
                            font.bold: true
                        }

                        // A country with several cities unfolds.
                        AppIcon {
                            Layout.preferredWidth: 20
                            Layout.preferredHeight: 20
                            visible: row.group
                            name: "chevron"
                            color: Theme.textSecondary
                            rotation: row.expanded ? 90 : 0
                        }
                    }
                }
            }

            Item {
                Layout.fillWidth: true
                implicitHeight: Theme.spacingLarge
            }
        }
    }
}
