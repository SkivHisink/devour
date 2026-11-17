import QtQuick

// The bridge itself owns no native tray. Tests use an in-memory sink; the
// desktop shell supplies its SystemTrayIcon only after capability discovery.
Item {
    id: adapter

    required property var applicationController
    property var sink: null
    property bool initialized: false
    readonly property bool notificationsAvailable:
        sink !== null && sink.available === true && sink.supportsMessages === true

    visible: false

    function synchronizeAvailability() {
        if (initialized) {
            applicationController.setSubscriptionNotificationAvailable(notificationsAvailable)
        }
    }

    onNotificationsAvailableChanged: synchronizeAvailability()
    Component.onCompleted: {
        initialized = true
        synchronizeAvailability()
    }
    Component.onDestruction: {
        if (initialized && applicationController) {
            applicationController.setSubscriptionNotificationAvailable(false)
        }
    }

    Connections {
        target: adapter.applicationController

        function onSubscriptionReminderMessage(title, body) {
            if (adapter.notificationsAvailable) {
                adapter.sink.showSubscriptionMessage(title, body)
            }
        }
    }

    Connections {
        target: adapter.sink

        function onSubscriptionMessageClicked() {
            adapter.sink.restore()
            adapter.applicationController.subscriptionNotificationActivated()
        }
    }
}
