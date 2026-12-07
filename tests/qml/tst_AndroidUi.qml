import QtQuick
import QtQuick.Controls.Basic
import QtTest
import Devour

// Also runs with the host Qt qmltestrunner and the production QML sources.
// Android-only focus and tooltip expectations are exercised on an Android host;
// the offline desktop run checks QML loading and preserves desktop behavior.
TestCase {
    id: testCase
    name: "AndroidUi"
    width: 440
    height: 800
    visible: true
    when: windowShown

    QtObject {
        id: controller
        property bool clientLifecycleBusy: false
        property string clientLifecycleState: "unenrolled"
        property string clientLifecycleError: "none"
        property bool demoMode: false
        property bool clientRecoverable: false
        property bool clientNeedsAccessKey: true
        property bool clientLifecycleConfigured: true
        property string clientAccountError: ""
        property bool canDisconnect: false
        property bool clientCanDeactivate: false
        property bool clientPendingDeactivation: false
        property bool clientCanSwitchAccount: false
        property bool canResetLocalKeys: false
        property var clientAccounts: []
        property int translationRevision: 0
        signal clientLifecycleChanged()
        function isCompleteAccessKey(value) { return false }
        function accessKeyInputGuidance(value) { return "" }
        function isAccessKeyInputRejected(value) { return false }
        function formatAccessKeyInput(value) { return value }
    }

    BottomTabBar {
        id: tabs
        width: parent.width
        anchors.bottom: parent.bottom
    }
    AppButton {
        id: button
        text: "A very long button label that overflows"
        width: 100
    }
    PageHeader {
        id: header
        y: 60
        width: parent.width
        title: "Access key"
        actionIcon: "settings"
        actionName: "Settings"
    }
    StackView {
        id: stack
        y: 140
        width: parent.width
        height: 590
        initialItem: ActivationPage {
            rootPage: true
            applicationController: controller
        }
    }
    SignalSpy { id: tabClick; target: tabs; signalName: "tabClicked" }
    SignalSpy { id: firstClick; signalName: "clicked" }
    Component {
        id: firstTouchButton
        AppButton { width: 180; height: 52; z: 100; text: "First touch" }
    }
    Component {
        id: firstTouchConnectionButton
        ConnectionButton { x: 200; y: 80; width: 200; height: 200; z: 100 }
    }

    function init() {
        failOnWarning(/(TypeError|ReferenceError|Unable to assign|Binding loop)/)
    }

    function test_androidHoverPolicy() {
        compare(Theme.hoverTooltipsEnabled, Qt.platform.os !== "android")
    }

    function test_navigationClick() {
        const tab = findChild(tabs, "keysTab")
        verify(tab !== null)
        tabClick.clear()
        mouseClick(tab)
        compare(tabClick.count, 1)
        compare(tabClick.signalArguments[0][0], 3)
        mouseClick(findChild(tabs, "serversTab"))
        compare(tabClick.count, 2)
        compare(tabClick.signalArguments[1][0], 1)
        if (Qt.platform.os === "android") compare(tab.ToolTip.visible, false)
    }

    function test_tooltipControlsLoad() {
        verify(button.visible)
        verify(findChild(header, "pageActionButton") !== null)
    }

    function test_firstTouchAfterFocusChange_data() {
        return [
            { tag: "ordinary action", component: firstTouchButton },
            { tag: "Start power button", component: firstTouchConnectionButton }
        ]
    }

    function test_firstTouchAfterFocusChange(data) {
        const action = createTemporaryObject(data.component, testCase)
        verify(action !== null)
        firstClick.target = action
        firstClick.clear()
        // Exercise actual press/release delivery, rather than invoking the
        // clicked() signal. Moving focus away must never consume a first tap.
        header.forceActiveFocus()
        verify(!action.activeFocus)
        const x = action.width / 2
        const y = action.height / 2
        touchEvent(action).press(0, action, x, y).commit()
        touchEvent(action).release(0, action, x, y).commit()
        tryCompare(firstClick, "count", 1)
        wait(120) // Let the power button's pressed scale animation settle.
        header.forceActiveFocus()
        touchEvent(action).press(0, action, x, y).commit()
        touchEvent(action).release(0, action, x, y).commit()
        tryCompare(firstClick, "count", 2)
        firstClick.target = null
    }

    function test_unavailableStartAcceptsOneTouchForNativeDiagnosis() {
        const action = createTemporaryObject(firstTouchConnectionButton, testCase,
            { startAvailable: false, allowUnavailablePress: true })
        verify(action !== null)
        verify(action.enabled)
        firstClick.target = action
        firstClick.clear()
        touchEvent(action).press(0, action, action.width/2, action.height/2).commit()
        touchEvent(action).release(0, action, action.width/2, action.height/2).commit()
        tryCompare(firstClick, "count", 1)
        action.stopping = true
        verify(!action.enabled)
        action.stopping = false
        action.busy = true
        verify(!action.enabled)
        action.cancelAvailable = true
        verify(action.enabled)
        firstClick.target = null
    }

    function test_activationFieldRequiresTapOnAndroid() {
        const field = findChild(stack.currentItem, "accessKeyField")
        verify(field !== null)
        compare(field.focusPolicy,
                Qt.platform.os === "android" ? Qt.ClickFocus : Qt.StrongFocus)
        if (Qt.platform.os === "android") compare(field.activeFocus, false)
        mouseClick(field)
        tryCompare(field, "activeFocus", true)
    }
}
