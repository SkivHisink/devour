import QtQuick
import QtQuick.Controls.Basic
import QtTest
import Devour

// Actual key page and public controller; clipboard and runtime are offscreen
// in-memory fixtures. No installed agent, real API or owner credential is used.
TestCase {
    id: testCase
    name: "AccessKeyInputV2"
    when: windowShown
    width: 440
    height: 800
    visible: true

    readonly property string oneKey: "G004-1061-050R-3GG2-8A1C-60T3-GFSC-0721-S0ZC-E7DW"
    readonly property string twoKey: "G004-1061-050R-3GG2-8A1C-60T3-GFSC-0721-S0ZF-336S-0K06-XXDE-Y0"

    ActivationPage {
        id: page
        anchors.fill: parent
        rootPage: true
        applicationController: testDriver.controller
    }

    // Card visibility and refusal wording use a public-model test double. It makes
    // an internal account ID available without touching protected account files;
    // paste/recovery cases below still use the real C++ controller and codec.
    QtObject {
        id: maskedController
        readonly property string internalAccountId: "deadcafedeadcafedeadcafedeadcafe"
        property bool clientLifecycleBusy: false
        property string clientLifecycleState: "enrolled_offline"
        property string clientLifecycleError: "none"
        property bool demoMode: false
        property bool clientRecoverable: false
        property bool clientNeedsAccessKey: false
        property bool clientProfileReady: true
        property bool clientLifecycleConfigured: true
        property string clientAccountError: ""
        property bool canDisconnect: false
        property bool clientCanDeactivate: false
        property bool clientPendingDeactivation: false
        property bool clientCanSwitchAccount: false
        property var clientAccounts: [{id: internalAccountId, title: "Synthetic plan",
            ordinal: 1, active: true, enrolled: true}]
        property int reactivationCalls: 0
        property int newKeyCalls: 0
        property string submittedNewKey: ""
        signal clientLifecycleChanged()
        function beginNewAccessKey() { ++newKeyCalls }
        function replaceAccessKey(value) {
            ++reactivationCalls
            submittedNewKey = value
            clientLifecycleError = "access_key_bound"
            clientLifecycleChanged()
        }
        function isCompleteAccessKey(value) { return testDriver.controller.isCompleteAccessKey(value) }
        function accessKeyInputGuidance(value) { return testDriver.controller.accessKeyInputGuidance(value) }
        function isAccessKeyInputRejected(value) { return testDriver.controller.isAccessKeyInputRejected(value) }
        function formatAccessKeyInput(value) { return testDriver.controller.formatAccessKeyInput(value) }
    }

    ActivationPage {
        id: maskedPage
        anchors.fill: parent
        rootPage: true
        visible: false
        applicationController: maskedController
    }

    function init() {
        const window = testCase.Window.window
        verify(window !== null)
        window.width = 440
        window.height = 800
        testDriver.reset()
        // The driver reuses its real controller. A fresh explicit bootstrap
        // clears the previous case's local draft mode after its worker settles.
        // This is local fake state only: it submits no key and clears no data.
        tryCompare(testDriver.controller, "clientLifecycleBusy", false)
        tryCompare(testDriver.controller, "clientCatalogBusy", false)
        testDriver.startLifecycle()
        tryCompare(testDriver.controller, "clientProfileReady", true)
        tryCompare(testDriver.controller, "clientLifecycleBusy", false)
        tryCompare(testDriver.controller, "clientCatalogBusy", false)
        testDriver.setPairingUnenrolledFixture()
        tryCompare(testDriver.controller, "clientNeedsAccessKey", true)
        tryCompare(testDriver.controller, "clientLifecycleBusy", false)
        tryCompare(testDriver.controller, "clientCatalogBusy", false)
        page.keyText = ""
        page.attempted = false
        page.replacingPendingKey = false
        page.editingKey = false
        page.addingAccount = false
        page.completingPending = false
        page.visible = true
        maskedPage.visible = false
        maskedPage.editingKey = false
        maskedPage.addingAccount = false
        maskedPage.keyText = ""
        maskedPage.attempted = false
        maskedPage.replacingPendingKey = false
        maskedPage.completingPending = false
        maskedController.clientLifecycleState = "enrolled_offline"
        maskedController.clientLifecycleError = "none"
        maskedController.clientRecoverable = false
        maskedController.clientNeedsAccessKey = false
        maskedController.clientProfileReady = true
        maskedController.clientCanDeactivate = false
        maskedController.clientCanSwitchAccount = false
        maskedController.clientAccountError = ""
        maskedController.reactivationCalls = 0
        maskedController.newKeyCalls = 0
        maskedController.submittedNewKey = ""
    }

    function cleanup() {
        const menu = findChild(page, "accessKeyContextMenu")
        if (menu !== null) menu.close()
        const popup = findChild(page, "otherConnectionMethodsPopup")
        if (popup !== null) popup.close()
        testDriver.releaseActivation(false)
    }

    function test_storageRecoveryErrorIsVisibleBeforeSubmittingAKey() {
        page.visible = false
        maskedPage.visible = true
        maskedController.clientLifecycleState = "recovery_required"
        maskedController.clientProfileReady = false
        maskedController.clientLifecycleError = "client_storage_unavailable"
        maskedController.clientLifecycleChanged()
        verify(!maskedPage.attempted)
        verify(maskedPage.failureText.includes("could not open its saved accounts"))
        verify(!maskedPage.failureText.includes("client_storage_unavailable"))
        maskedController.clientLifecycleError = "none"
        maskedController.clientAccountError = "account_index_write_failed"
        maskedController.clientLifecycleChanged()
        verify(maskedPage.failureText.includes("could not save its accounts"))
    }

    function cleanupTestCase() { testDriver.shutdown() }

    function fieldInView() {
        const field = findChild(page, "accessKeyField")
        verify(field !== null && field.visible && field.enabled)
        let flickable = field.parent
        while (flickable && flickable.contentY === undefined) flickable = flickable.parent
        verify(flickable !== null)
        const point = field.mapToItem(flickable.contentItem, 0, 0)
        flickable.contentY = Math.max(0, Math.min(point.y - 24,
            flickable.contentHeight - flickable.height))
        wait(0)
        field.forceActiveFocus()
        return field
    }

    function inlineKeyAction(keyPage) {
        const paste = findChild(keyPage, "pasteAccessKeyButton")
        return paste !== null ? paste : findChild(keyPage, "clearAccessKeyButton")
    }

    function pasteKey(raw, path) {
        verify(testDriver.setTestClipboardText(raw))
        const field = fieldInView()
        field.selectAll()
        if (path === "keyboard") {
            keyClick(Qt.Key_V, Qt.ControlModifier)
        } else if (path === "menu") {
            mouseClick(field, field.width / 2, field.height / 2, Qt.RightButton)
            const menu = findChild(page, "accessKeyContextMenu")
            verify(menu !== null)
            tryCompare(menu, "visible", true)
            const paste = findChild(menu, "pasteAccessKeyMenuItem")
            verify(paste !== null && paste.enabled)
            mouseClick(paste)
            tryCompare(menu, "visible", false)
        } else {
            const clear = findChild(page, "clearAccessKeyButton")
            if (clear !== null && clear.visible) {
                mouseClick(clear)
                tryCompare(page, "keyText", "")
            }
            const paste = findChild(page, "pasteAccessKeyButton")
            verify(paste !== null && paste.enabled)
            mouseClick(paste)
        }
    }

    function test_inlineKeyActionsClearAndPasteAgain() {
        const field = fieldInView()
        verify(testDriver.setTestClipboardText(" \t" + twoKey.toLowerCase() + "\r\n"))
        const paste = findChild(page, "pasteAccessKeyButton")
        verify(paste !== null && paste.visible && paste.enabled)
        compare(paste.ToolTip.text, "Paste")
        compare(paste.Accessible.name, "Paste")
        mouseClick(paste)
        tryCompare(page, "keyText", twoKey)
        const resetsBefore = testDriver.newAccessKeyCallCount()
        // Formatting a pasted draft must preserve the field's binding to the
        // public model. A later reset must clear the actual text and action.
        page.keyText = ""
        compare(field.text, "")
        const pasteAfterModelReset = findChild(page, "pasteAccessKeyButton")
        verify(pasteAfterModelReset !== null && pasteAfterModelReset.visible)
        compare(testDriver.controller.clientLifecycleBusy, false)
        compare(testDriver.newAccessKeyCallCount(), resetsBefore)
        compare(testDriver.activationCallCount(), 0)
        mouseClick(pasteAfterModelReset)
        tryCompare(page, "keyText", twoKey)
        const clear = findChild(page, "clearAccessKeyButton")
        verify(clear !== null && clear.visible && clear.enabled)
        compare(clear.ToolTip.text, "Clear")
        compare(clear.Accessible.name, "Clear")

        // Long keys must leave the actionable area inside the field, separate
        // from its editable text; its centre must be a usable pointer target.
        const corner = clear.mapToItem(field, 0, 0)
        verify(clear.width >= 24 && clear.height >= 24)
        verify(corner.x >= field.width / 2 && corner.y >= 0)
        verify(corner.x + clear.width <= field.width)
        verify(corner.y + clear.height <= field.height)
        verify(field.width - field.rightPadding <= corner.x)
        verify(findChild(page, "activateButton").enabled)
        mouseClick(clear)
        tryCompare(page, "keyText", "")
        compare(field.text, "")
        compare(page.keyComplete, false)
        compare(findChild(page, "activateButton").enabled, false)
        compare(testDriver.controller.clientLifecycleBusy, false)
        compare(testDriver.newAccessKeyCallCount(), resetsBefore)
        compare(page.failureText, "")

        verify(testDriver.setTestClipboardText(oneKey))
        const pasteAgain = findChild(page, "pasteAccessKeyButton")
        verify(pasteAgain !== null && pasteAgain.visible && pasteAgain.enabled)
        mouseClick(pasteAgain)
        tryCompare(page, "keyText", oneKey)
        verify(findChild(page, "activateButton").enabled)
        compare(testDriver.activationCallCount(), 0)
        compare(testDriver.agentEventCount(), 0)
    }

    function test_pasteKeyboardMenuAndButton_data() {
        return [{tag: "ctrl-v-one-address", path: "keyboard", key: oneKey},
            {tag: "ctrl-v-two-addresses", path: "keyboard", key: twoKey},
            {tag: "right-click-one-address", path: "menu", key: oneKey},
            {tag: "right-click-two-addresses", path: "menu", key: twoKey},
            {tag: "paste-button-one-address", path: "button", key: oneKey},
            {tag: "paste-button-two-addresses", path: "button", key: twoKey}]
    }

    function test_pasteKeyboardMenuAndButton(data) {
        const raw = " \t" + data.key.toLowerCase().replace(/-/g, " -\n") + "\r\n "
        pasteKey(raw, data.path)
        tryCompare(page, "keyText", data.key)
        compare(findChild(page, "accessKeyField").text, data.key)
        compare(page.keyComplete, true)
        compare(findChild(page, "activateButton").enabled, true)
        compare(testDriver.submittedActivationKey(), "")
        compare(testDriver.agentEventCount(), 0)
    }

    function test_failedAndPendingCanAcceptAnotherKey_data() {
        return [{tag: "server-rejected-key", pending: false}, {tag: "accepted-but-profile-pending", pending: true}]
    }

    function test_failedAndPendingCanAcceptAnotherKey(data) {
        if (data.pending) {
            testDriver.setActivationPendingFixture()
            tryCompare(testDriver.controller, "clientRecoverable", true)
            compare(testDriver.controller.clientLifecycleError, "provisioning_failed")
            verify(page.failureText.length > 0)
            verify(page.failureText.indexOf("api_failure") < 0)
        } else {
            page.keyText = oneKey
            testDriver.holdNextActivation()
            findChild(page, "activateButton").clicked()
            tryCompare(testDriver.controller, "clientLifecycleBusy", true)
            testDriver.releaseActivation(false)
            tryCompare(testDriver.controller, "clientLifecycleBusy", false)
            verify(page.failureText.length > 0)
        }
        const replace = findChild(page, "enterAnotherKeyButton")
        const resetsBefore = testDriver.newAccessKeyCallCount()
        if (data.pending) {
            verify(!findChild(page, "accessKeyField").visible)
            verify(replace.visible && replace.enabled)
            replace.clicked()
        } else {
            // A refused key remains directly editable; no extra reset button
            // is needed in the ordinary, unactivated form.
            const field = fieldInView()
            const activationsBeforeClear = testDriver.activationCallCount()
            const clear = findChild(page, "clearAccessKeyButton")
            verify(clear !== null && clear.visible && clear.enabled)
            mouseClick(clear)
            compare(page.keyText, "")
            compare(field.text, "")
            compare(testDriver.controller.clientLifecycleBusy, false)
            compare(testDriver.newAccessKeyCallCount(), resetsBefore)
            pasteKey("  " + twoKey + "\n", "button")
            tryCompare(page, "keyText", twoKey)
            compare(findChild(page, "activateButton").enabled, true)
            compare(testDriver.controller.clientLifecycleBusy, false)
            compare(testDriver.newAccessKeyCallCount(), resetsBefore)
            compare(testDriver.activationCallCount(), activationsBeforeClear)
            compare(testDriver.agentEventCount(), 0)
            return
        }
        compare(page.keyText, "")
        const field = fieldInView()
        verify(field.enabled)
        pasteKey("  " + twoKey + "\n", "button")
        tryCompare(testDriver.controller, "clientLifecycleBusy", false)
        tryVerify(function() { return testDriver.newAccessKeyCallCount() === resetsBefore + 1 })
        compare(page.keyText, twoKey)
        compare(field.text, twoKey)
        compare(findChild(page, "activateButton").enabled, true)
        compare(testDriver.agentEventCount(), 0)
    }

    function test_busyReplaceAndBoundedRecoveryRemainResponsive() {
        testDriver.setActivationPendingFixture()
        tryCompare(testDriver.controller, "clientRecoverable", true)
        const recoveriesBefore = testDriver.recoveryCallCount()
        findChild(page, "activateButton").clicked()
        verify(!findChild(page, "accessKeyField").visible)
        verify(findChild(page, "enterAnotherKeyButton").visible)
        tryVerify(function() { return testDriver.recoveryCallCount() > recoveriesBefore })
        tryCompare(testDriver.controller, "clientLifecycleBusy", false)
        verify(!findChild(page, "accessKeyField").visible)
        verify(findChild(page, "enterAnotherKeyButton").enabled)
        wait(250)
        compare(testDriver.controller.clientLifecycleBusy, false)
        verify(testDriver.recoveryCallCount() <= recoveriesBefore + 2)

        findChild(page, "enterAnotherKeyButton").clicked()
        tryCompare(testDriver.controller, "clientLifecycleBusy", false)
        pasteKey(oneKey, "button")
        tryCompare(page, "keyText", oneKey)
        testDriver.holdNextActivation()
        findChild(page, "activateButton").clicked()
        tryCompare(testDriver.controller, "clientLifecycleBusy", true)
        tryVerify(function() { return testDriver.submittedActivationKey() === oneKey })
        verify(fieldInView().enabled)
        const resetsBefore = testDriver.newAccessKeyCallCount()
        // While a draft is being submitted the same field remains editable;
        // replacing its selection cancels delivery while retaining recovery.
        pasteKey(twoKey, "keyboard")
        tryCompare(testDriver.controller, "clientLifecycleBusy", false)
        tryVerify(function() { return testDriver.newAccessKeyCallCount() === resetsBefore + 1 })
        compare(page.keyText, twoKey)
        compare(findChild(page, "accessKeyField").text, twoKey)
        compare(page.failureText, "")
        compare(testDriver.agentEventCount(), 0)
    }

    function test_pending503AnotherKeyActivatesNewKey_data() {
        return [{tag: "new-key-success", pending: false},
            {tag: "new-key-also-pending-503", pending: true}]
    }

    function test_pending503AnotherKeyActivatesNewKey(data) {
        // The old pending request failed with the real public 503 reason. The
        // submitted draft reaches the activation boundary. The controller's
        // separate account tests cover different known keys; the lifecycle
        // tests prove exact replay for the same key and legacy journals.
        testDriver.setActivationPendingFixture()
        tryCompare(testDriver.controller, "clientRecoverable", true)
        tryCompare(testDriver.controller, "clientLifecycleBusy", false)
        compare(testDriver.controller.clientLifecycleError, "provisioning_failed")
        verify(!findChild(page, "accessKeyField").visible)
        const resetsBefore = testDriver.newAccessKeyCallCount()
        const observationsBefore = testDriver.observeCallCount()
        const recoveriesBefore = testDriver.recoveryCallCount()
        const activationsBefore = testDriver.activationCallCount()
        const retirementsBefore = testDriver.pendingRetirementCallCount()

        findChild(page, "enterAnotherKeyButton").clicked()
        tryVerify(function() { return testDriver.newAccessKeyCallCount() === resetsBefore + 1 })
        tryCompare(testDriver.controller, "clientLifecycleBusy", false)
        compare(testDriver.controller.clientRecoverable, false)
        compare(testDriver.controller.clientNeedsAccessKey, true)
        compare(testDriver.controller.clientLifecycleError, "none")
        compare(testDriver.observeCallCount(), observationsBefore + 1)
        compare(testDriver.pendingRetirementCallCount(), retirementsBefore)
        compare(testDriver.recoveryCallCount(), recoveriesBefore)
        compare(page.keyText, "")

        pasteKey(" \t" + twoKey.toLowerCase().replace(/-/g, " -\n") + "\r\n", "keyboard")
        tryCompare(page, "keyText", twoKey)
        verify(page.keyComplete)
        verify(findChild(page, "activateButton").enabled)
        testDriver.holdNextActivation()
        findChild(page, "activateButton").clicked()
        tryVerify(function() { return testDriver.activationCallCount() === activationsBefore + 1 })
        tryVerify(function() { return testDriver.submittedActivationKey() === twoKey })
        tryCompare(testDriver.controller, "clientLifecycleBusy", true)
        compare(testDriver.observeCallCount(), observationsBefore + 1)
        compare(testDriver.pendingRetirementCallCount(), retirementsBefore)
        compare(testDriver.recoveryCallCount(), recoveriesBefore)
        verify(testDriver.controller.clientLifecycleError !== "activation_reset_failed")

        if (data.pending) {
            testDriver.releaseActivationPending()
            tryCompare(testDriver.controller, "clientLifecycleBusy", false)
            tryCompare(testDriver.controller, "clientRecoverable", true)
            compare(testDriver.controller.clientProfileReady, false)
            compare(testDriver.controller.clientLifecycleError, "provisioning_failed")
            verify(!findChild(page, "accessKeyField").visible)
            verify(!inlineKeyAction(page).visible)
            compare(findChild(page, "activateButton").text, "Finish activation")
            verify(findChild(page, "activateButton").enabled)
            const another = findChild(page, "enterAnotherKeyButton")
            verify(another.visible && another.enabled)
            const reason = findChild(page, "accessKeyStatusReason")
            verify(reason.visible)
            verify(reason.text.includes("The server could not set up your connection. Try again later."))
            verify(!reason.text.includes("provisioning_failed"))
            tryCompare(reason, "lineCount", 1)
            another.clicked()
            tryVerify(function() { return testDriver.newAccessKeyCallCount() === resetsBefore + 2 })
            tryCompare(testDriver.controller, "clientLifecycleBusy", false)
            verify(fieldInView().enabled)
            compare(page.keyText, "")
            compare(testDriver.controller.clientLifecycleError, "none")
            compare(testDriver.observeCallCount(), observationsBefore + 2)
            compare(testDriver.pendingRetirementCallCount(), retirementsBefore)
            compare(testDriver.recoveryCallCount(), recoveriesBefore)
            compare(testDriver.activationCallCount(), activationsBefore + 1)
            compare(testDriver.agentEventCount(), 0)
            return
        }
        testDriver.releaseActivation(true)
        tryCompare(testDriver.controller, "clientProfileReady", true)
        tryCompare(testDriver.controller, "clientLifecycleBusy", false)
        compare(testDriver.controller.clientLifecycleError, "none")
        tryCompare(page, "keyText", "")
        verify(findChild(page, "activatedKeyCard").visible)
        verify(!findChild(page, "accessKeyField").visible)
        compare(testDriver.recoveryCallCount(), recoveriesBefore)
        compare(testDriver.agentEventCount(), 0)
    }

    function visibleText(item) {
        if (!item || item.visible === false) return ""
        let result = typeof item.text === "string" ? item.text + "\n" : ""
        if (item.children) {
            for (let child of item.children) result += visibleText(child)
        }
        return result
    }

    function test_simpleKeyStates_data() {
        return [{tag: "empty", state: "empty"}, {tag: "pending", state: "pending"},
            {tag: "activated", state: "activated"}]
    }

    function test_simpleKeyStates(data) {
        let shownPage = page
        if (data.state === "pending") {
            testDriver.setActivationPendingFixture()
            tryCompare(testDriver.controller, "clientRecoverable", true)
        } else if (data.state === "activated") {
            page.visible = false
            maskedPage.visible = true
            maskedPage.keyText = oneKey // A leftover draft is not the active key.
            shownPage = maskedPage
        }
        const field = findChild(shownPage, "accessKeyField")
        const action = inlineKeyAction(shownPage)
        const activate = findChild(shownPage, "activateButton")
        const another = findChild(shownPage, "enterAnotherKeyButton")
        const card = findChild(shownPage, "activatedKeyCard")
        const reason = findChild(shownPage, "accessKeyStatusReason")
        verify(field !== null && action !== null && activate !== null && another !== null)
        compare(field.visible, data.state === "empty")
        compare(action.visible, data.state === "empty")
        compare(activate.visible, data.state !== "activated")
        compare(another.visible, data.state !== "empty")
        compare(card.visible, data.state === "activated")
        verify(findChild(shownPage, "otherConnectionMethodsButton").visible)
        compare(findChild(shownPage, "otherConnectionMethodsPopup"), null)
        compare(findChild(shownPage, "devicePairingCode"), null)
        compare(findChild(shownPage, "offlineProfileButton"), null)
        if (data.state === "empty") {
            compare(reason.visible, false)
            compare(activate.enabled, false)
            verify(!visibleText(shownPage).includes("one-time code"))
        } else if (data.state === "pending") {
            verify(reason.visible && reason.text.length > 0)
            verify(reason.text.includes("The server could not set up your connection. Try again later."))
            tryCompare(reason, "lineCount", 1)
            verify(!reason.text.includes("api_failure") && !reason.text.includes("provisioning_failed"))
            compare(activate.text, "Finish activation")
        } else {
            const mask = findChild(shownPage, "currentKeyMask")
            verify(mask.visible && /[\u2022*]{2,}/.test(mask.text))
            const text = visibleText(shownPage)
            verify(!text.includes(maskedController.internalAccountId))
            verify(!text.includes("cafe")) // No account-ID suffix presented as a key.
            verify(!text.includes(oneKey))
            compare(reason.visible, false)
        }
        compare(testDriver.agentEventCount(), 0)
    }

    function test_otherConnectionMethodsAreExplicit() {
        compare(findChild(page, "otherConnectionMethodsPopup"), null)
        compare(findChild(page, "devicePairingCode"), null)
        findChild(page, "otherConnectionMethodsButton").clicked()
        tryVerify(function() { return findChild(page, "otherConnectionMethodsPopup") !== null })
        const popup = findChild(page, "otherConnectionMethodsPopup")
        tryCompare(popup, "opened", true)
        verify(findChild(popup, "devicePairingCode") !== null)
        compare(testDriver.pairingCallCount(), 0)
        compare(testDriver.agentEventCount(), 0)
        popup.close()
        tryVerify(function() { return findChild(page, "otherConnectionMethodsPopup") === null })
        compare(findChild(page, "devicePairingCode"), null)
        verify(findChild(page, "accessKeyField").visible)
    }

    function test_activatedReactivationIsExplicitAndShowsRefusal_data() {
        return [{tag: "already-activated", committedDuringReset: false},
            {tag: "pending-reset-discovers-committed-activation", committedDuringReset: true}]
    }

    function test_activatedReactivationIsExplicitAndShowsRefusal(data) {
        // Public-model page contract only: native persisted activation and
        // preservation of an existing profile are exercised by controller tests
        // and the real-controller connected-profile case below.
        page.visible = false
        maskedPage.visible = true
        maskedController.clientCanDeactivate = true
        maskedController.clientCanSwitchAccount = true
        const field = findChild(maskedPage, "accessKeyField")
        const card = findChild(maskedPage, "activatedKeyCard")
        const explanation = findChild(maskedPage, "reactivationExplanation")
        const another = findChild(maskedPage, "enterAnotherKeyButton")
        if (data.committedDuringReset) {
            maskedController.clientLifecycleState = "recovery_required"
            maskedController.clientLifecycleError = "provisioning_failed"
            maskedController.clientRecoverable = true
            maskedController.clientProfileReady = false
            maskedController.clientLifecycleChanged()
            verify(!card.visible && !field.visible)
            mouseClick(another)
            verify(field.visible && field.enabled)
            compare(maskedController.newKeyCalls, 1)
            compare(maskedController.reactivationCalls, 0)
            // The authenticated local observation discovers that the previous
            // activation was already committed. Return to the card, without
            // treating an old pending-form click as fresh activation consent.
            maskedController.clientLifecycleState = "enrolled_offline"
            maskedController.clientLifecycleError = "none"
            maskedController.clientRecoverable = false
            maskedController.clientProfileReady = true
            maskedController.clientLifecycleChanged()
            verify(card.visible && !field.visible && !explanation.visible)
            compare(maskedController.reactivationCalls, 0)
        }
        const previousLocalResets = maskedController.newKeyCalls
        verify(card.visible && !field.visible)
        verify(visibleText(maskedPage).includes("Device activated"))
        verify(explanation !== null && !explanation.visible)
        compare(another.text, "Activate again with another key")
        compare(maskedController.reactivationCalls, 0)
        compare(maskedController.newKeyCalls, previousLocalResets)
        mouseClick(another)
        verify(field.visible && field.enabled)
        verify(!card.visible)
        verify(explanation.visible && explanation.text.length > 0)
        compare(explanation.textFormat, Text.PlainText)
        compare(maskedController.reactivationCalls, 0)
        compare(maskedController.newKeyCalls, previousLocalResets)
        maskedPage.keyText = twoKey
        const activate = findChild(maskedPage, "activateButton")
        compare(activate.text, "Activate again")
        verify(activate.enabled)
        mouseClick(activate)
        compare(maskedController.reactivationCalls, 1)
        compare(maskedController.submittedNewKey, twoKey)
        compare(maskedController.newKeyCalls, previousLocalResets)
        const reason = findChild(maskedPage, "accessKeyStatusReason")
        verify(reason.visible && reason.text === "This key is already bound to a device. Use another key.")
        verify(!reason.text.includes("access_key_bound") && !reason.text.includes("unauthorized"))
        compare(reason.textFormat, Text.PlainText)
        tryCompare(reason, "lineCount", 1)
        verify(field.visible && field.enabled)
        compare(testDriver.agentEventCount(), 0)
    }

    function test_activatedAnotherKeyKeepsWorkingProfile() {
        // Real controller + fake agent: entering a draft must not retire the
        // working profile or interrupt an existing connection before submit.
        testDriver.reset()
        tryCompare(testDriver.controller, "clientLifecycleBusy", false)
        tryCompare(testDriver.controller, "clientCatalogBusy", false)
        testDriver.startLifecycle()
        tryCompare(testDriver.controller, "clientProfileReady", true)
        tryCompare(testDriver.controller, "clientLifecycleBusy", false)
        page.editingKey = false
        page.replacingPendingKey = false
        page.completingPending = false
        verify(findChild(page, "activatedKeyCard").visible)
        testDriver.controller.start()
        tryCompare(testDriver.controller, "connectionState", "Online")
        const candidate = testDriver.controller.activeCandidateId
        const events = testDriver.agentEventCount()
        const activationCalls = testDriver.activationCallCount()
        const recoveryCalls = testDriver.recoveryCallCount()
        const resetCalls = testDriver.newAccessKeyCallCount()
        const observeCalls = testDriver.observeCallCount()
        const replacementCalls = testDriver.replacementCallCount()
        findChild(page, "enterAnotherKeyButton").clicked()
        verify(findChild(page, "accessKeyField").visible)
        compare(page.keyText, "")
        compare(testDriver.controller.clientLifecycleBusy, false)
        wait(50) // Allow any wrongly queued native observation to arrive.
        compare(testDriver.controller.clientProfileReady, true)
        compare(testDriver.controller.connectionState, "Online")
        compare(testDriver.controller.activeCandidateId, candidate)
        compare(testDriver.controller.canDisconnect, true)
        compare(testDriver.agentEventCount(), events)
        compare(testDriver.activationCallCount(), activationCalls)
        compare(testDriver.recoveryCallCount(), recoveryCalls)
        compare(testDriver.newAccessKeyCallCount(), resetCalls)
        compare(testDriver.observeCallCount(), observeCalls)
        compare(testDriver.replacementCallCount(), replacementCalls)
        testDriver.controller.stop()
        tryCompare(testDriver.controller, "connectionState", "Disconnected")
    }
}
