import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import Devour

Page {
    id: page

    required property var applicationController

    // Route choices shared with the Servers and Connection pages.
    required property RouteSettings routeSettings

    // Navigation is owned by the application shell; this page only asks.
    signal activationRequested()
    signal locationsRequested()

    readonly property string exitCountry: {
        // A C++ invokable has no translation dependency of its own.
        const revision = applicationController.translationRevision || 0
        return applicationController.countryName(routeSettings.currentExitRegion)
    }
    readonly property string exitFlag:
        applicationController.flagSource(routeSettings.currentExitRegion)
    readonly property string entryDescription: {
        const code = applicationController.activeEntryCode || ""
        const server = routeSettings.entryServers.find(entry => entry.code === code)
        return server ? (server.description || "") : ""
    }
    readonly property string exitDescription: routeSettings.currentExitOption
        ? (routeSettings.currentExitOption.description || "") : ""
    readonly property string temporaryExitCountry: {
        const revision = applicationController.translationRevision || 0
        const region = applicationController.temporaryExitRegion || ""
        return region.length > 0 ? applicationController.countryName(region) : ""
    }

    readonly property bool protectedConnection: applicationController.online
    readonly property bool mobilePlatform: Qt.platform.os === "android" || Qt.platform.os === "ios"
    readonly property bool liveTrafficAvailable: mobilePlatform
        ? applicationController.trafficCountersAvailable === true
        : true
    readonly property bool connecting: applicationController.busy
    readonly property int automaticReconnectSeconds: applicationController.automaticReconnectSeconds ?? -1
    readonly property bool reconnecting: automaticReconnectSeconds >= 0
    readonly property bool stopRetryAvailable: applicationController.stopRetryAvailable === true
    readonly property bool serviceStopCleanupPending: connectionState === "StoppedWithCleanupPending"
    readonly property bool offlineProtected:
        applicationController.offlineProtected
    readonly property string connectionState:
        applicationController.connectionState

    // Whether traffic is actually contained, which is a different question
    // from whether the state machine reached Online. Only this may back a
    // "Protected" claim in the UI.
    readonly property string protectionState:
        applicationController.protectionState
    readonly property bool trafficProtected:
        applicationController.trafficProtected

    // The mock composition runs on FakeVpnAgent. Rather than repeating the
    // word "prototype" inside every status string, the build mode is stated
    // once, as a badge, and the status text stays product-shaped.
    readonly property bool demoMode: applicationController.demoMode

    // No credentials on this device yet. Connecting is not merely disabled in
    // this state - there is a concrete thing the user can do, so the main
    // action becomes that instead of a dead button.
    readonly property bool activationRequired:
        applicationController.clientNeedsAccessKey

    // An activation that the service accepted and then failed to finish. Also
    // something the user can act on, and act on without spending another device
    // slot, so it belongs on the main action rather than buried in an error.
    readonly property bool recoveryAvailable:
        applicationController.clientRecoverable

    readonly property bool activationPending:
        activationRequired || recoveryAvailable

    // A service session that is already running but not yet adopted (e.g. its
    // protection read is still pending) is not "starting": the main action
    // must stay STOP, never a disabled busy circle.
    readonly property bool serviceStarting:
        !activationPending && !protectedConnection && !connecting
        && !stopRetryAvailable && !offlineProtected
        && applicationController.clientServiceStarting === true

    // A configured build that is neither activated nor ready cannot connect.
    // Saying so beats a button that silently does nothing.
    readonly property bool profileUnavailable:
        !demoMode && !activationPending
        && !applicationController.clientProfileReady

    readonly property bool serviceUnavailable:
        applicationController.clientLifecycleError === "service_unavailable"

    readonly property bool connectionUnavailable:
        !activationPending && !serviceStarting && !protectedConnection && !connecting && !reconnecting
        && !applicationController.canStart && !applicationController.canRetry
        && !offlineProtected

    // The saved profile belonged to the previous boot of this computer; the
    // app is fetching a fresh one. Routine after a restart, not a failure.
    readonly property bool profileUpdating:
        applicationController.clientLifecycleBusy
        || applicationController.clientLifecycleError
            === "profile_refresh_required"

    // Only the outcome of an explicit Activate or Connect belongs here.
    readonly property string lifecycleFailure:
        applicationController.homeActionError

    // Subscription notifications still lead to the compact plan card, which
    // is always on screen (the page does not scroll).
    function focusSubscriptionCard() {
        if (!subscriptionCard.visible) return
        subscriptionCard.forceActiveFocus()
    }

    readonly property string standbyStatus: {
        if (!page.protectedConnection && !page.connecting) return ""
        if (Qt.platform.os === "ios") return qsTr("Reserve unavailable")
        const route = applicationController.standbyRouteSummary
        switch (applicationController.standbyState) {
        case "Ready": return route.length > 0
            ? (page.mobilePlatform ? qsTr("Reserve ready: %1").arg(route) : qsTr("Reserve: %1 ready").arg(route)) : qsTr("Reserve ready")
        case "Preparing": return route.length > 0
            ? qsTr("Reserve: %1 preparing").arg(route) : qsTr("Reserve preparing")
        case "Promoting": return qsTr("Reserve is taking over")
        case "Failed":
        case "Unavailable":
        case "Unsupported": return page.standbyUnavailableText(applicationController.standbyUnavailableReason)
        default: return ""
        }
    }
    // Say why there is no reserve: the bare "unavailable" gave the user nothing to act on.
    function standbyUnavailableText(reason) {
        switch (reason) {
        case "user_pool": return qsTr("Reserve unavailable: only one selected entry")
        case "exit_no_eligible": return qsTr("Reserve unavailable: selected exit has no eligible reserve")
        case "no_eligible_candidate":
        case "no_different_entry": return qsTr("Reserve unavailable: no eligible reserve candidate")
        case "no_different_fault_domain": return qsTr("Reserve unavailable: entries share one fault domain")
        case "active_fault_domain_missing": return qsTr("Reserve unavailable: an entry is missing its fault domain")
        case "active_awg_standby_unsupported": return qsTr("Reserve unavailable: active AmneziaWG cannot hand over safely yet")
        case "candidate_in_cooldown": return qsTr("Reserve unavailable: waiting after a failed reserve")
        case "prepare_failed": return qsTr("Reserve unavailable: reserve preparation failed")
        case "standby_unhealthy": return qsTr("Reserve unavailable: reserve tunnel is unhealthy")
        case "promotion_failed": return qsTr("Reserve unavailable: promotion failed")
        case "insufficient_capacity": return qsTr("Reserve unavailable: VPN service has no spare tunnel slot")
        case "agent_unsupported": return qsTr("Reserve unavailable: VPN service cannot keep a standby tunnel")
        default: return qsTr("Reserve unavailable")
        }
    }

    // Selecting, Connecting and Switching follow each other within one
    // attempt: shown as one steady "connecting" state, so nothing flashes.
    readonly property string displayState:
        connectionState === "ForeignVpn" ? connectionState
        : page.connecting || page.reconnecting ? "Connecting" : connectionState

    readonly property color stateColor: Theme.stateColor(displayState)

    // Bytes in the units the WireGuard client uses (binary, 1024).
    function formatBytes(bytes) {
        const units = [qsTr("B"), qsTr("KB"), qsTr("MB"), qsTr("GB"), qsTr("TB")]
        let value = bytes > 0 ? bytes : 0
        let unit = 0
        while (value >= 1024 && unit < units.length - 1) {
            value /= 1024
            ++unit
        }
        const decimals = unit === 0 ? 0 : value < 10 ? 2 : value < 100 ? 1 : 0
        return Number(value).toLocaleString(Qt.locale(), "f", decimals)
            + " " + units[unit]
    }

    // Badge text: human words in the interface language, never the internal
    // state names.
    readonly property string stateBadge: {
        switch (page.displayState) {
        case "Connecting":
            return qsTr("CONNECTING")
        case "Online":
            return qsTr("CONNECTED")
        case "Degraded":
            return qsTr("UNSTABLE")
        case "ForeignVpn":
        case "CoolingDown":
        case "StopUnconfirmed":
            return qsTr("WAITING")
        case "Stopping":
            return qsTr("STOPPING")
        case "OfflineProtected":
            return qsTr("BLOCKED")
        default:
            return qsTr("OFF")
        }
    }

    readonly property string statusTitle: {
        if (page.serviceStopCleanupPending) return page.lifecycleFailure
        if (page.connectionState === "ForeignVpn") return qsTr("Another VPN is active")
        if (page.connectionState === "StopUnconfirmed") return page.lifecycleFailure
        if (page.activationPending) {
            return qsTr("No access key")
        }
        if (page.connectionState === "Stopping") return qsTr("Stopping VPN")
        if (page.reconnecting) return qsTr("Reconnecting…")
        if (page.serviceStarting) return qsTr("Starting the VPN service…")
        if (page.connectionUnavailable) {
            return qsTr("Connection unavailable")
        }
        if (page.profileUnavailable) {
            if (page.serviceUnavailable) {
                return qsTr("VPN service unavailable")
            }
            return page.profileUpdating
                ? qsTr("Updating profile")
                : qsTr("No profile yet")
        }
        // Reaching Online says the tunnel came up; it does not say leaks are
        // blocked. Claiming protection from the state machine alone would be
        // exactly the lie the protection state exists to prevent.
        if (page.connectionState === "Online") {
            return page.trafficProtected
                ? qsTr("Protected")
                : qsTr("Protection unverified")
        }
        if (page.protectionState === "InvariantUnknown") {
            return qsTr("Protection unverified")
        }

        switch (page.displayState) {
        case "Connecting":
            return qsTr("Connecting")
        case "Degraded":
            return qsTr("Connection degraded")
        case "CoolingDown":
            return qsTr("Cooling down")
        case "OfflineProtected":
            return qsTr("Offline protected")
        default:
            return qsTr("Ready")
        }
    }

    readonly property string statusDetail: {
        if (page.serviceStopCleanupPending) return applicationController.startUnavailableReason
        if (page.connectionState === "StopUnconfirmed"
                || page.connectionState === "Stopping"
                || page.connectionState === "ForeignVpn") return ""
        if (page.activationPending) return qsTr("Add an access key in the bottom panel.")
        if (page.reconnecting) return qsTr("Next attempt in %1 s").arg(page.automaticReconnectSeconds)
        if (page.serviceStarting) return ""
        if (page.connectionUnavailable) return applicationController.startUnavailableReason
        if (page.profileUnavailable) return ""
        if (page.connectionState === "Online") {
            // The entry is alive: a failing Internet check is only a hint and
            // never changes the connection state.
            if (applicationController.egressCheckFailing)
                return qsTr("Internet check is failing. The VPN connection is kept.")
            return page.trafficProtected
                ? qsTr("Traffic is routed through the active entry")
                : qsTr("The tunnel is up, but leak blocking is not verified")
        }
        switch (page.displayState) {
        case "Connecting": return applicationController.connectionProgress
        case "OfflineProtected": return qsTr("Offline protected")
        default: return page.routeSettings.customized
            ? qsTr("Custom route is ready") : qsTr("Automatic route is ready")
        }
    }

    background: Rectangle {
        color: Theme.background
    }

    ColumnLayout {
        anchors.fill: parent
        anchors.leftMargin: Theme.spacingLarge
        anchors.rightMargin: Theme.spacingLarge
        anchors.topMargin: Theme.spacingMedium
        anchors.bottomMargin: Theme.spacingMedium
        spacing: Theme.spacingMedium

        RowLayout {
            Layout.fillWidth: true
            spacing: Theme.spacingMedium

            ColumnLayout {
                Layout.fillWidth: true
                spacing: 2

                Label {
                    text: qsTr("Devour")
                    color: Theme.textPrimary
                    font.pixelSize: Theme.fontTitle
                    font.bold: true
                }

                Label {
                    text: qsTr("Private by default")
                    color: Theme.textSecondary
                    font.pixelSize: Theme.fontCaption
                }
            }

            StatusBadge {
                text: page.demoMode
                    ? qsTr("DEMO BUILD")
                    : page.stateBadge
                accentColor: page.demoMode
                    ? Theme.warning
                    : page.stateColor
            }
        }

        UpdateNotice {
            id: updateNotice
            Layout.fillWidth: true
            compact: true
            controller: page.applicationController.updateDiscoveryController ?? null
        }

        // The status block is centred between the header and the footer and
        // never scrolls: the window is tall enough for it. On a screen too
        // short for the window the whole block is scaled down instead.
        Item {
            id: centreArea

            Layout.fillWidth: true
            Layout.fillHeight: true

            ColumnLayout {
                id: centreColumn
                objectName: "homeCentreColumn"

                width: centreArea.width
                anchors.centerIn: parent
                scale: Math.min(1, centreArea.height / Math.max(1, implicitHeight))
                // The update notice takes its height from the gaps here, so
                // that it does not scale the block down.
                spacing: updateNotice.visible ? Theme.spacingSmall : Theme.spacingMedium

                Label {
                    Layout.fillWidth: true
                    objectName: "homeStatusTitle"
                    text: page.statusTitle
                    color: page.protectedConnection
                        ? Theme.primary
                        : Theme.textPrimary
                    font.pixelSize: Theme.fontDisplay
                    font.bold: true
                    horizontalAlignment: Text.AlignHCenter
                    wrapMode: Text.WordWrap
                }

                Label {
                    Layout.fillWidth: true
                    objectName: "homeStatusDetail"
                    visible: text.length > 0
                    text: page.statusDetail
                    color: Theme.textSecondary
                    font.pixelSize: Theme.fontBody
                    horizontalAlignment: Text.AlignHCenter
                    wrapMode: Text.WordWrap
                }

                ConnectionButton {
                    objectName: "connectionButton"

                    Layout.alignment: Qt.AlignHCenter
                    Layout.topMargin: updateNotice.visible ? Theme.spacingSmall : Theme.spacingMedium
                    Layout.bottomMargin: Layout.topMargin
                    protectedConnection: page.protectedConnection || page.stopRetryAvailable
                    busy: !page.serviceStopCleanupPending && (page.connecting || page.reconnecting || page.serviceStarting
                        || (!page.activationPending && !page.stopRetryAvailable
                            && (Qt.platform.os !== "android" || !page.applicationController.clientProfileReady)
                            && page.applicationController.clientLifecycleBusy))
                    retryAvailable: page.applicationController.canRetry
                    startAvailable: page.applicationController.canStart
                        || (!page.serviceStopCleanupPending && page.activationPending)
                    unavailableLabel: page.serviceStopCleanupPending ? qsTr("CLEANUP") : ""
                    Accessible.description: page.serviceStopCleanupPending ? page.statusDetail : ""
                    allowUnavailablePress: Qt.platform.os === "android"
                    // Same power control before and after activation; a missing
                    // key only changes its destination to the bottom key tab.
                    activationRequired: false
                    recoveryRequired: false
                    // Selecting, connecting or switching: pressing again
                    // abandons the attempt and releases the block at once.
                    cancelAvailable: page.connecting || page.reconnecting
                    stopping: page.applicationController.stopping === true

                    // A press that began on CANCEL stays a cancel even when
                    // the attempt ends before the release: it must never
                    // turn into a fresh Start after a failure.
                    property bool pressedWhileConnecting: false
                    property bool pressedWhileReconnecting: false

                    onPressed: {
                        pressedWhileConnecting = page.connecting
                        pressedWhileReconnecting = page.reconnecting
                        if (page.mobilePlatform && typeof page.applicationController.reportConnectionButtonPress === "function")
                            page.applicationController.reportConnectionButtonPress()
                    }
                    onCanceled: {
                        pressedWhileConnecting = false
                        pressedWhileReconnecting = false
                    }

                    onClicked: {
                        const cancelling = page.connecting
                            || pressedWhileConnecting
                        const stoppingRecovery = page.reconnecting || pressedWhileReconnecting
                        pressedWhileConnecting = false
                        pressedWhileReconnecting = false
                        if (stoppingRecovery) {
                            page.applicationController.stop()
                        } else if (cancelling) {
                            page.applicationController.cancelConnection()
                        } else if (page.stopRetryAvailable) {
                            // Unconfirmed cleanup comes first: the button says STOP.
                            page.applicationController.stop()
                        } else if (page.activationPending) {
                            page.activationRequested()
                        } else if (page.protectedConnection) {
                            page.applicationController.stop()
                        } else if (page.applicationController.canRetry) {
                            page.applicationController.retry()
                        } else {
                            if (page.routeSettings.applyManagedProtocolPin()) {
                                page.applicationController.start()
                            } else {
                                page.applicationController.reportConnectPreparationFailure()
                            }
                        }
                    }
                }

                Label {
                    objectName: "lifecycleFailure"
                    Layout.fillWidth: true
                    visible: text.length > 0 && !page.serviceStopCleanupPending
                    text: page.lifecycleFailure
                    textFormat: Text.PlainText
                    color: Theme.danger
                    font.pixelSize: Theme.fontCaption
                    horizontalAlignment: Text.AlignHCenter
                    wrapMode: Text.WordWrap
                }

                Label {
                    objectName: "lanRestoreNotice"
                    Layout.fillWidth: true
                    visible: page.protectedConnection && !!page.applicationController.protectionController
                        && page.applicationController.protectionController.lanRestoreRequired
                    text: qsTranslate("ProtectionPanel", "Reconnect the LAN: its password was not kept in memory.")
                    color: Theme.textSecondary
                    font.pixelSize: Theme.fontCaption
                    horizontalAlignment: Text.AlignHCenter
                    wrapMode: Text.WordWrap
                }

                RowLayout {
                    Layout.fillWidth: true
                    visible: page.applicationController.desktopRestorePending === true && !page.protectedConnection

                    Label {
                        Layout.fillWidth: true
                        text: qsTr("Waiting to restore the saved connection.")
                        color: Theme.textSecondary
                        font.pixelSize: Theme.fontCaption
                        wrapMode: Text.WordWrap
                    }
                    AppButton {
                        text: qsTr("Cancel restore")
                        onClicked: page.applicationController.cancelDesktopRestore()
                    }
                }

                // The location in use at a glance; pressing it opens the
                // Locations page. Keeps the former button's object name for
                // the UI tests.
                AbstractButton {
                    id: routeCard

                    objectName: "advancedRouteButton"

                    Layout.fillWidth: true
                    Layout.maximumWidth: 440
                    Layout.alignment: Qt.AlignHCenter
                    // Nothing to route before a key is activated; the main
                    // button already leads to activation.
                    visible: !page.activationPending
                    hoverEnabled: true
                    padding: Theme.spacingMedium
                    text: {
                        if (page.exitCountry.length === 0) {
                            return page.routeSettings.exitSummary
                        }
                        const place = page.routeSettings.currentExitPlace
                        return place.length > 0 && place !== page.exitCountry
                            ? page.exitCountry + ", " + place
                            : page.exitCountry
                    }
                    Accessible.role: Accessible.Button
                    Accessible.name: qsTr("Location: %1. Change the location")
                        .arg(text + (page.temporaryExitCountry.length > 0
                            ? ", " + qsTr("Temporarily: %1").arg(page.temporaryExitCountry) : ""))
                    Accessible.description: [page.exitDescription, page.entryDescription].filter(
                        function (part) { return part.length > 0 }).join(", ")
                    onClicked: page.locationsRequested()

                    background: Rectangle {
                        radius: Theme.radiusMedium
                        color: routeCard.down
                            ? Theme.surfaceInteractive
                            : Theme.surfaceElevated
                        border.width: 1
                        border.color: page.routeSettings.customized
                            ? Theme.primary
                            : routeCard.hovered
                              ? Theme.outlineStrong
                              : Theme.outline
                    }

                    contentItem: RowLayout {
                        spacing: Theme.spacingMedium
                        opacity: routeCard.enabled ? 1.0 : 0.6

                        // The exit country's plain flag; a globe until one is
                        // known.
                        Image {
                            objectName: "exitCountryFlag"
                            Layout.preferredWidth: 38
                            Layout.preferredHeight: 24
                            visible: page.exitFlag.length > 0
                            source: page.exitFlag
                            fillMode: Image.PreserveAspectFit
                            smooth: true
                            mipmap: true
                        }

                        Rectangle {
                            objectName: "exitCountryPlaceholder"
                            implicitWidth: 40
                            implicitHeight: 40
                            visible: page.exitFlag.length === 0
                            radius: Theme.radiusSmall
                            color: Theme.primaryMuted

                            AppIcon {
                                anchors.centerIn: parent
                                width: 22
                                height: 22
                                name: "globe"
                                color: Theme.primary
                            }
                        }

                        ColumnLayout {
                            Layout.fillWidth: true
                            spacing: 2

                            Label {
                                Layout.fillWidth: true
                                text: routeCard.text
                                textFormat: Text.PlainText
                                color: Theme.textPrimary
                                font.pixelSize: Theme.fontLabel
                                font.bold: true
                                wrapMode: Text.WordWrap
                            }

                            // The entry and protocol in use while there is
                            // one ("ENX-03 (AmneziaWG)"), the chosen route
                            // otherwise.
                            Label {
                                objectName: "temporaryExitCountry"
                                Layout.fillWidth: true
                                visible: page.temporaryExitCountry.length > 0
                                text: visible ? qsTr("Temporarily: %1").arg(page.temporaryExitCountry) : ""
                                textFormat: Text.PlainText
                                color: Theme.textSecondary
                                font.pixelSize: Theme.fontCaption
                                wrapMode: Text.WordWrap
                            }

                            Label {
                                objectName: "routeCardExitDescription"
                                Layout.fillWidth: true
                                Layout.minimumWidth: 0
                                visible: text.length > 0
                                text: page.exitDescription
                                textFormat: Text.PlainText
                                color: Theme.textSecondary
                                font.pixelSize: Theme.fontCaption
                                elide: Text.ElideRight
                            }

                            Label {
                                objectName: "routeCardDetail"

                                Layout.fillWidth: true
                                text: page.applicationController.activeRouteSummary.length > 0
                                    ? page.applicationController.activeRouteSummary
                                    : page.routeSettings.entryStatusText
                                        + "  ·  "
                                        + page.routeSettings.protocolSummary
                                textFormat: Text.PlainText
                                color: Theme.textSecondary
                                font.pixelSize: Theme.fontCaption
                                wrapMode: Text.WordWrap
                            }

                            Label {
                                objectName: "routeCardEntryDescription"
                                Layout.fillWidth: true
                                Layout.minimumWidth: 0
                                visible: text.length > 0
                                text: page.entryDescription
                                textFormat: Text.PlainText
                                color: Theme.textSecondary
                                font.pixelSize: Theme.fontCaption
                                elide: Text.ElideRight
                            }

                            Label {
                                objectName: "standbyStatus"
                                Layout.fillWidth: true
                                visible: text.length > 0
                                text: page.standbyStatus
                                textFormat: Text.PlainText
                                color: Theme.textSecondary
                                font.pixelSize: Theme.fontCaption
                                wrapMode: Text.WordWrap
                            }
                        }

                        AppIcon {
                            implicitWidth: 18
                            implicitHeight: 18
                            name: "chevron"
                            color: Theme.textSecondary
                        }
                    }
                }

                // This connection's traffic, live, as the WireGuard client
                // shows it.
                Label {
                    objectName: "trafficStatistics"

                    Layout.fillWidth: true
                    visible: page.protectedConnection
                    text: !page.liveTrafficAvailable
                        ? qsTr("Traffic counters are unavailable for this connection")
                        : qsTr("Received %1  ·  Sent %2")
                        .arg(page.formatBytes(
                            page.applicationController.sessionReceivedBytes))
                        .arg(page.formatBytes(
                            page.applicationController.sessionSentBytes))
                    color: Theme.textSecondary
                    font.pixelSize: Theme.fontCaption
                    horizontalAlignment: Text.AlignHCenter
                    wrapMode: Text.WordWrap
                }

                // Plan and traffic, when the operator publishes them for this
                // device. Nothing at all otherwise: another operator's API, or
                // no answer yet, is not an error worth a line on this screen.
                Rectangle {
                    id: subscriptionCard
                    objectName: "subscriptionCard"

                    readonly property var status:
                        page.applicationController.subscription
                    readonly property bool limited:
                        status.available && !status.unlimited
                    readonly property real usedFraction: limited
                        && status.limitBytes > 0
                        ? Math.max(0, Math.min(1, status.usedBytes / status.limitBytes)) : 0

                    function expiryText(value) {
                        return value && typeof value.toLocaleDateString === "function"
                            ? qsTr("until %1").arg(value.toLocaleDateString(
                                Qt.locale(), Locale.ShortFormat)) : ""
                    }

                    function gigabytes(bytes) {
                        // GiB, the unit the operator's plan limits are in.
                        const value = bytes / 1073741824
                        return value < 10 ? value.toFixed(1)
                                          : Math.round(value).toString()
                    }

                    // "This device": the server's count lags (or, for some
                    // routes, never sees this device), so the traffic this
                    // app has carried since the server's last figure is added
                    // on top. Each new server figure becomes the base; the
                    // line never goes down while the app runs.
                    QtObject {
                        id: deviceCounter

                        property real base: 0
                        // Session bytes already folded into base.
                        property real sessionMark: 0
                        property real lastSession: 0
                        property real lastServer: -1
                        readonly property real shown:
                            base + Math.max(0, lastSession - sessionMark)

                        function sessionBytes() {
                            const controller = page.applicationController
                            return controller.sessionReceivedBytes + controller.sessionSentBytes
                        }

                        function fold() {
                            const now = sessionBytes()
                            if (now < lastSession) {
                                // A new connection (or none): keep what the
                                // previous one carried.
                                base += Math.max(0, lastSession - sessionMark)
                                sessionMark = 0
                            }
                            lastSession = now
                        }

                        function adoptServer() {
                            if (!subscriptionCard.status.available) {
                                return
                            }
                            const server = subscriptionCard.status.deviceUsedBytes || 0
                            if (server === lastServer) {
                                return
                            }
                            fold()
                            base = lastServer < 0 ? server : Math.max(server, shown)
                            sessionMark = lastSession
                            lastServer = server
                        }
                    }

                    onStatusChanged: deviceCounter.adoptServer()
                    Component.onCompleted: deviceCounter.adoptServer()

                    Connections {
                        target: page.applicationController
                        function onConnectionChanged() {
                            deviceCounter.fold()
                        }
                    }

                    Layout.fillWidth: true
                    Layout.topMargin: Theme.spacingSmall
                    Layout.maximumWidth: 440
                    Layout.alignment: Qt.AlignHCenter
                    visible: !page.activationPending && status.available === true
                    implicitHeight: subscriptionColumn.implicitHeight
                        + 2 * Theme.spacingMedium
                    radius: Theme.radiusMedium
                    color: Theme.surfaceElevated
                    border.width: 1
                    border.color: activeFocus ? Theme.outlineStrong : Theme.outline

                    activeFocusOnTab: true

                    ColumnLayout {
                        id: subscriptionColumn

                        anchors.fill: parent
                        anchors.margins: Theme.spacingMedium
                        spacing: Theme.spacingTiny

                        RowLayout {
                            visible: !Theme.mobilePlatform
                            Layout.fillWidth: true

                            Label {
                                Layout.fillWidth: true
                                objectName: !Theme.mobilePlatform ? "subscriptionTitle" : "desktopInactive_subscriptionTitle"
                                text: subscriptionCard.status.title || ""
                                textFormat: Text.PlainText
                                color: Theme.textPrimary
                                font.pixelSize: Theme.fontLabel
                                font.bold: true
                                wrapMode: Text.WordWrap
                            }

                            AppButton {
                                objectName: !Theme.mobilePlatform ? "subscriptionKeyButton" : "desktopInactive_subscriptionKeyButton"
                                implicitHeight: 32
                                leftPadding: Theme.spacingSmall + 4
                                rightPadding: Theme.spacingSmall + 4
                                font.pixelSize: Theme.fontCaption
                                text: qsTr("Keys")
                                Accessible.name: qsTr("Manage access keys")
                                onClicked: page.activationRequested()
                            }

                            Label {
                                objectName: !Theme.mobilePlatform ? "subscriptionPaidExpiry" : "desktopInactive_subscriptionPaidExpiry"
                                text: subscriptionCard.expiryText(
                                    subscriptionCard.status.expiresAt)
                                color: Theme.textSecondary
                                font.pixelSize: Theme.fontCaption
                            }
                        }

                        GridLayout {
                            visible: Theme.mobilePlatform
                            Layout.fillWidth: true
                            columns: width < 360 ? 2 : 3
                            columnSpacing: Theme.spacingSmall
                            rowSpacing: Theme.spacingTiny

                            Label {
                                Layout.fillWidth: true
                                Layout.columnSpan: parent.columns === 2 ? 2 : 1
                                objectName: Theme.mobilePlatform ? "subscriptionTitle" : "androidInactive_subscriptionTitle"
                                text: subscriptionCard.status.title || ""
                                textFormat: Text.PlainText
                                color: Theme.textPrimary
                                font.pixelSize: Theme.fontLabel
                                font.bold: true
                                wrapMode: Text.WordWrap
                            }

                            AppButton {
                                objectName: Theme.mobilePlatform ? "subscriptionKeyButton" : "androidInactive_subscriptionKeyButton"
                                implicitHeight: 32
                                leftPadding: Theme.spacingSmall + 4
                                rightPadding: Theme.spacingSmall + 4
                                font.pixelSize: Theme.fontCaption
                                text: qsTr("Keys")
                                Accessible.name: qsTr("Manage access keys")
                                onClicked: page.activationRequested()
                            }

                            Label {
                                Layout.fillWidth: true
                                objectName: Theme.mobilePlatform ? "subscriptionPaidExpiry" : "androidInactive_subscriptionPaidExpiry"
                                horizontalAlignment: Text.AlignRight
                                wrapMode: Text.Wrap
                                text: subscriptionCard.expiryText(
                                    subscriptionCard.status.expiresAt)
                                color: Theme.textSecondary
                                font.pixelSize: Theme.fontCaption
                            }
                        }

                        Label {
                            Layout.fillWidth: true
                            objectName: "subscriptionPlanTraffic"
                            text: !subscriptionCard.status.available
                                ? ""
                                : subscriptionCard.limited
                                ? qsTr("Plan traffic: %1 of %2 GB")
                                    .arg(subscriptionCard.gigabytes(
                                        subscriptionCard.status.usedBytes))
                                    .arg(subscriptionCard.gigabytes(
                                        subscriptionCard.status.limitBytes))
                                : qsTr("Plan traffic: %1 GB, unlimited")
                                    .arg(subscriptionCard.gigabytes(
                                        subscriptionCard.status.usedBytes))
                            color: Theme.textSecondary
                            font.pixelSize: Theme.fontCaption
                            wrapMode: Text.WordWrap
                        }

                        Rectangle {
                            Layout.fillWidth: true
                            objectName: "subscriptionTrafficBar"
                            visible: subscriptionCard.limited
                            implicitHeight: 4
                            radius: 2
                            color: Theme.surfaceInteractive

                            Rectangle {
                                width: parent.width * subscriptionCard.usedFraction
                                height: parent.height
                                radius: parent.radius
                                color: subscriptionCard.usedFraction >= 0.9
                                    ? Theme.danger
                                    : subscriptionCard.usedFraction >= 0.75
                                    ? Theme.warning
                                    : Theme.primary
                            }
                        }

                        RowLayout {
                            Layout.fillWidth: true
                            Label {
                                Layout.fillWidth: true
                                objectName: "subscriptionDeviceTraffic"
                                text: page.mobilePlatform
                                    ? page.liveTrafficAvailable
                                      ? qsTr("This connection: %1").arg(page.formatBytes(
                                          page.applicationController.sessionReceivedBytes
                                          + page.applicationController.sessionSentBytes))
                                      : qsTr("This connection: traffic unavailable")
                                    : qsTr("This device: %1 GB").arg(subscriptionCard.gigabytes(deviceCounter.shown))
                                color: Theme.textSecondary
                                font.pixelSize: Theme.fontCaption
                                wrapMode: Text.WordWrap
                            }
                            AppButton {
                                objectName: "subscriptionRenewButton"
                                text: qsTr("Renew")
                                visible: subscriptionCard.status.renewAvailable === true
                                enabled: subscriptionCard.status.busy !== true
                                onClicked: page.applicationController.renewSubscription()
                            }
                        }

                        Label {
                            objectName: "subscriptionServerDeviceTraffic"
                            Layout.fillWidth: true
                            visible: page.mobilePlatform
                            text: qsTr("Reported by server for this device: %1 GB").arg(
                                subscriptionCard.gigabytes(subscriptionCard.status.deviceUsedBytes || 0))
                            color: Theme.textSecondary
                            font.pixelSize: Theme.fontCaption
                            wrapMode: Text.Wrap
                        }
                    }
                }

                AppButton {
                    id: stopProtectionButton

                    objectName: "stopProtectionButton"
                    Layout.alignment: Qt.AlignHCenter
                    visible: page.offlineProtected
                    enabled: page.applicationController.stopping !== true
                    text: qsTr("STOP PROTECTION")
                    Accessible.name: text
                    onClicked: page.applicationController.stop()
                }
            }
        }

        Label {
            Layout.fillWidth: true
            visible: page.demoMode
            text: qsTr("Demo build - no real tunnel is started")
            color: Theme.textSecondary
            font.pixelSize: Theme.fontCaption
            horizontalAlignment: Text.AlignHCenter
        }

    }
}
