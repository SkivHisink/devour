pragma ComponentBehavior: Bound

import QtQuick
import Qt.labs.platform as Platform

// The notification-area icon that keeps the application reachable while its
// window is hidden.
//
// Closing the window does not end the program: the tunnel is the reason the
// program runs, and a user who closes a window to tidy the screen should not
// have to know that doing so also gave up their connection status, the
// failover watch and the one-click disconnect. The icon is the way back, and
// "Quit" in its menu is the way out.
Platform.SystemTrayIcon {
    id: tray

    required property var window
    required property var applicationController

    property bool hintShown: false
    property bool subscriptionMessageShown: false
    property string lastRecoveryMessage: ""
    readonly property bool protectionNeedsAttention: !!tray.applicationController
        && !tray.applicationController.online && !!tray.applicationController.protectionController
        && tray.applicationController.protectionController.recoveryRequired === true

    signal quitRequested()
    signal subscriptionMessageClicked()
    signal protectionSettingsRequested()

    visible: available
    // The plain mark when off; a blue check badge while the VPN carries the
    // traffic; a red "!" badge while internet is blocked or degraded.
    icon.source: {
        const controller = tray.applicationController
        if (controller && controller.online)
            return "qrc:/devour/tray-connected.png"
        const state = controller ? controller.connectionState : ""
        if (state === "OfflineProtected" || state === "DegradedProtected"
                || state === "Degraded")
            return "qrc:/devour/tray-attention.png"
        return "qrc:/devour/tray-icon.png"
    }
    tooltip: {
        const controller = tray.applicationController
        if (!controller)
            return qsTr("Devour")
        if (controller.online)
            return qsTr("Devour: connected")
        if (controller.busy)
            return qsTr("Devour: connecting")
        return qsTr("Devour: not connected")
    }

    function restore() {
        if (tray.window.visibility === Window.Minimized
                || tray.window.visibility === Window.Hidden) {
            tray.window.showNormal()
        } else {
            tray.window.show()
        }
        tray.window.raise()
        tray.window.requestActivate()
    }

    // Said once per run, the first time the window goes away, so the user
    // learns where it went without being told again every time.
    function announceHidden() {
        if (tray.hintShown || !tray.supportsMessages)
            return
        tray.hintShown = true
        tray.subscriptionMessageShown = false
        tray.showMessage(
            qsTr("Devour is still running"),
            qsTr("The app keeps working in the notification area. Use Quit from its menu to exit."))
    }

    function showSubscriptionMessage(title, body) {
        if (!tray.available || !tray.supportsMessages) return
        tray.subscriptionMessageShown = true
        tray.showMessage(title, body)
    }

    property Connections recoveryObserver: Connections {
        target: tray.applicationController
        ignoreUnknownSignals: true
        function onPresentationChanged() {
            const controller = tray.applicationController
            const message = controller.protectionRecoveryBusy ? "" : controller.protectionRecoveryMessage || ""
            if (message === tray.lastRecoveryMessage) return
            tray.lastRecoveryMessage = message
            if (message.length > 0 && !tray.window.visible && tray.available && tray.supportsMessages) {
                tray.subscriptionMessageShown = false
                tray.showMessage(qsTr("Devour"), message)
            }
        }
    }

    onActivated: function(reason) {
        if (reason === Platform.SystemTrayIcon.Trigger
                || reason === Platform.SystemTrayIcon.DoubleClick) {
            tray.restore()
        }
    }

    onMessageClicked: {
        if (tray.subscriptionMessageShown) tray.subscriptionMessageClicked()
        else tray.restore()
    }

    menu: Platform.Menu {
        Platform.MenuItem {
            text: qsTr("Open Devour")
            onTriggered: tray.restore()
        }

        // Disconnect only: connecting applies the route choices made on the
        // home page, so it stays there rather than being duplicated here.
        Platform.MenuItem {
            text: qsTr("Disconnect")
            visible: !!tray.applicationController
                && tray.applicationController.canDisconnect
            onTriggered: tray.applicationController.stop()
        }

        Platform.MenuSeparator {}

        Platform.MenuItem {
            text: qsTranslate("ApplicationSettingsPage", "Connection protection")
            visible: tray.protectionNeedsAttention
            onTriggered: {
                if (!tray.protectionNeedsAttention) return
                tray.protectionSettingsRequested()
                tray.restore()
            }
        }

        Platform.MenuItem {
            text: qsTr("Quit")
            onTriggered: tray.quitRequested()
        }
    }
}
