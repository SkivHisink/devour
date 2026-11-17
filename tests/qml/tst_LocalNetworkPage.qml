import QtQuick
import QtTest
import Devour

TestCase {
    id: testCase
    name: "LocalNetworkPage"
    when: windowShown
    width: 440
    height: 800
    visible: true
    readonly property var languageDriver: typeof languageTestDriver !== "undefined"
        ? languageTestDriver : null

    Rectangle { anchors.fill: parent; color: Theme.background }

    QtObject {
        id: fakeController
        property bool enabled: true
        property bool available: true
        property bool capabilityConfirmed: true
        readonly property bool offered: enabled && available && capabilityConfirmed
        property bool refreshRequired: false
        property bool busy: false
        property bool ownSource: false
        property string sourceLabel: ""
        property string ownEntryCode: ""
        property string sourceBinding: "operator"
        property bool routeUpdatePending: false
        property bool routesExpired: false
        property int ownedRoomLimit: -1
        property int savedMembershipLimit: -1
        property int ownedRooms: 0
        property int savedMemberships: 0
        property bool tariffExempt: false
        property bool limitsKnown: false
        property bool activationSupported: true
        property bool renameSupported: true
        property bool actionAccepted: true
        property string message: ""
        property string invite: ""
        property var networks: []
        property string lastAction: ""
        property string receivedId: ""
        property string receivedMember: ""
        property string receivedName: ""
        property string receivedEntry: ""
        property bool receivedActive: false
        function refresh() { lastAction = "refresh" }
        function createNetwork(entry, name) {
            lastAction = "create"; receivedEntry = entry; receivedName = name
        }
        function joinNetwork(value) { lastAction = "join"; receivedId = value }
        function leaveNetwork(id) { lastAction = "leave"; receivedId = id }
        function kickMember(id, member) {
            lastAction = "kick"; receivedId = id; receivedMember = member
        }
        function rotateInvite(id) { lastAction = "rotate"; receivedId = id }
        function closeNetwork(id) { lastAction = "close"; receivedId = id }
        function setNetworkActive(id, active) {
            lastAction = "active"; receivedId = id; receivedActive = active
            return actionAccepted
        }
        function renameNetwork(id, name) {
            lastAction = "rename"; receivedId = id; receivedName = name
            return actionAccepted
        }
    }

    LocalNetworkPage {
        id: page
        anchors.fill: parent
        controller: fakeController
        entryServers: [{code: "entry-a", displayName: "Test entry A"},
                       {code: "entry-b", displayName: "Test entry B"}]
        activeEntryCode: "entry-b"
    }

    function network(owner) {
        return {id: "network-1", name: "<b>Family</b>", entryCode: "entry-a", owner: owner,
            active: true, onlineMembers: 0, onlineStatusKnown: false,
            members: [
                {id: "mine", name: "My computer", addresses: ["10.90.0.11"], available: true, thisDevice: true},
                {id: "other", name: "<b>Phone</b>", addresses: ["10.90.1.12"], available: false, thisDevice: false}
            ]}
    }

    function init() {
        failOnWarning(/(TypeError|ReferenceError|Unable to assign|Binding loop)/)
        if (languageDriver !== null) languageDriver.resetFixture()
        findChild(page, "localNetworkConfirmation").close()
        findChild(page, "localNetworkRenameDialog").close()
        fakeController.enabled = true
        fakeController.capabilityConfirmed = true
        fakeController.refreshRequired = false
        fakeController.ownSource = false
        fakeController.sourceLabel = ""
        fakeController.ownEntryCode = ""
        fakeController.sourceBinding = "operator"
        fakeController.routeUpdatePending = false
        fakeController.routesExpired = false
        fakeController.ownedRoomLimit = -1
        fakeController.savedMembershipLimit = -1
        fakeController.ownedRooms = 0
        fakeController.savedMemberships = 0
        fakeController.tariffExempt = false
        fakeController.limitsKnown = false
        fakeController.activationSupported = true
        fakeController.renameSupported = true
        fakeController.actionAccepted = true
        fakeController.available = true
        fakeController.busy = false
        fakeController.message = ""
        fakeController.invite = ""
        fakeController.networks = []
        fakeController.lastAction = ""
        fakeController.receivedId = ""
        fakeController.receivedMember = ""
        fakeController.receivedName = ""
        fakeController.receivedEntry = ""
        fakeController.receivedActive = false
        findChild(page, "localNetworkName").text = ""
        findChild(page, "localNetworkJoinInvite").text = ""
        findChild(page, "localNetworkEntry").currentIndex = 0
        wait(0)
    }

    function test_unconfirmedCapabilityKeepsFormsHiddenAndRefreshAvailable() {
        fakeController.capabilityConfirmed = false
        fakeController.message = "Could not refresh"
        verify(!findChild(page, "localNetworkCreate").visible)
        verify(!findChild(page, "localNetworkJoin").visible)
        verify(findChild(page, "localNetworkRefresh").enabled)
        fakeController.capabilityConfirmed = true
        verify(findChild(page, "localNetworkCreate").visible)
        verify(findChild(page, "localNetworkJoin").visible)
    }

    function test_staleRoomListAllowsRefreshButBlocksMutations() {
        fakeController.networks = [network(true)]
        findChild(page, "localNetworkName").text = "Extra"
        findChild(page, "localNetworkJoinInvite").text = "invitation"
        fakeController.refreshRequired = true
        wait(0)
        verify(!findChild(page, "localNetworkCreate").enabled)
        verify(!findChild(page, "localNetworkJoin").enabled)
        verify(!findChild(page, "localNetworkActive_network-1").enabled)
        verify(findChild(page, "localNetworkRefresh").enabled)
    }

    function test_createUsesSelectedOperatorEntryAndTrimmedName() {
        const create = findChild(page, "localNetworkCreate")
        verify(!create.enabled)
        findChild(page, "localNetworkName").text = "  Family  "
        findChild(page, "localNetworkEntry").currentIndex = 1
        verify(create.enabled)
        create.clicked()
        compare(fakeController.lastAction, "create")
        compare(fakeController.receivedName, "Family")
        compare(fakeController.receivedEntry, "entry-b")
    }

    function test_joinAndReadOnlySelectableInvitation() {
        const join = findChild(page, "localNetworkJoin")
        verify(!join.enabled)
        findChild(page, "localNetworkJoinInvite").text = "  test-invitation  "
        verify(join.enabled)
        join.clicked()
        compare(fakeController.lastAction, "join")
        compare(fakeController.receivedId, "test-invitation")
        fakeController.invite = "local-invitation-test"
        const invite = findChild(page, "localNetworkInvite")
        verify(invite.readOnly)
        verify(invite.selectByMouse)
        compare(invite.text, fakeController.invite)
    }

    function test_sourceSupportAndBusyDisableChanges() {
        findChild(page, "localNetworkName").text = "Family"
        findChild(page, "localNetworkJoinInvite").text = "test-invitation"
        for (const property of ["enabled", "available"]) {
            fakeController[property] = false
            verify(!findChild(page, "localNetworkCreate").enabled)
            verify(!findChild(page, "localNetworkJoin").enabled)
            fakeController[property] = true
        }
        fakeController.busy = true
        verify(!findChild(page, "localNetworkCreate").enabled)
        verify(!findChild(page, "localNetworkJoin").enabled)
        verify(!findChild(page, "localNetworkRefresh").enabled)
    }

    function test_unavailableHidesAdmissionsAndShowsWarningOnlyOnce() {
        fakeController.available = false
        fakeController.message = "This operator does not offer local networks."
        verify(!findChild(page, "localNetworkCreate").visible)
        verify(!findChild(page, "localNetworkJoin").visible)
        verify(!findChild(page, "localNetworkName").visible)
        verify(!findChild(page, "localNetworkJoinInvite").visible)
        verify(!findChild(page, "localNetworkUnavailable").visible)
        verify(findChild(page, "localNetworkMessage").visible)
        fakeController.message = ""
        verify(findChild(page, "localNetworkUnavailable").visible)
        verify(!findChild(page, "localNetworkMessage").visible)
        fakeController.enabled = false
        verify(!findChild(page, "localNetworkUnavailable").visible)
        verify(findChild(page, "localNetworkSourceHint").visible)
    }

    function test_severalRoomsCanBeActiveAndEachWaitsForConfirmedState() {
        const first = network(true)
        const second = network(false)
        second.id = "network-2"
        second.name = "Games"
        second.active = false
        fakeController.networks = [first, second]
        wait(0)
        const firstSwitch = findChild(page, "localNetworkActive_network-1")
        const secondSwitch = findChild(page, "localNetworkActive_network-2")
        verify(firstSwitch.checked)
        verify(!secondSwitch.checked)
        verify(findChild(page, "localNetworkInactive_network-2").visible)
        secondSwitch.checked = true
        secondSwitch.clicked()
        compare(fakeController.lastAction, "active")
        compare(fakeController.receivedId, "network-2")
        verify(fakeController.receivedActive)
        verify(!secondSwitch.checked, "The switch must wait for the confirmed room state")
        second.active = true
        fakeController.networks = [first, second]
        wait(0)
        verify(findChild(page, "localNetworkActive_network-1").checked)
        verify(findChild(page, "localNetworkActive_network-2").checked)
        const activeFirst = findChild(page, "localNetworkActive_network-1")
        activeFirst.checked = false
        activeFirst.clicked()
        compare(fakeController.receivedId, "network-1")
        verify(!fakeController.receivedActive)
        verify(findChild(page, "localNetworkActive_network-2").checked)
        fakeController.busy = true
        verify(!findChild(page, "localNetworkActive_network-1").enabled)
        verify(!findChild(page, "localNetworkActive_network-2").enabled)
    }

    function test_oldSchema1HidesNewActionsWithSeparateExplanations() {
        fakeController.networks = [network(true)]
        fakeController.activationSupported = false
        fakeController.renameSupported = false
        // Limits do not prove that either endpoint exists.
        fakeController.limitsKnown = true
        wait(0)
        const active = findChild(page, "localNetworkActive_network-1")
        const rename = findChild(page, "localNetworkRename_network-1")
        verify(!active.visible && !active.enabled)
        verify(!rename.visible && !rename.enabled)
        verify(findChild(page, "localNetworkActivationUnsupported_network-1").visible)
        verify(findChild(page, "localNetworkRenameUnsupported_network-1").visible)
        verify(findChild(page, "localNetworkActivationUnsupported_network-1").text.includes("not confirmed"))
        verify(findChild(page, "localNetworkRenameUnsupported_network-1").text.includes("not confirmed"))
        active.checked = false
        active.clicked()
        rename.clicked()
        compare(fakeController.lastAction, "")
        verify(active.checked, "An unsupported action keeps the confirmed active state")
        verify(!findChild(page, "localNetworkRenameDialog").visible)
        verify(findChild(page, "localNetworkRotate_network-1").enabled)
        fakeController.activationSupported = true
        verify(active.visible && active.enabled)
        verify(!rename.visible)
        fakeController.activationSupported = false
        fakeController.renameSupported = true
        verify(!active.visible)
        verify(rename.visible && rename.enabled)
    }

    function test_newPost404DoesNotChangeConfirmedRoomState() {
        fakeController.networks = [network(true)]
        fakeController.actionAccepted = false
        wait(0)
        const active = findChild(page, "localNetworkActive_network-1")
        active.checked = false
        active.clicked()
        compare(fakeController.lastAction, "active")
        verify(active.checked, "A failed POST does not deactivate the room locally")
        findChild(page, "localNetworkRename_network-1").clicked()
        findChild(page, "localNetworkRenameInput").text = "Not saved"
        findChild(page, "localNetworkRenameDialog").accept()
        compare(fakeController.lastAction, "rename")
        compare(findChild(page, "localNetworkTitle_network-1").text, "<b>Family</b>")
        verify(fakeController.networks[0].active)
    }

    function test_ownerCanRenameWithTrimmedPlainTextAndCancel() {
        fakeController.networks = [network(true)]
        wait(0)
        const rename = findChild(page, "localNetworkRename_network-1")
        verify(rename.visible)
        rename.clicked()
        const dialog = findChild(page, "localNetworkRenameDialog")
        const input = findChild(page, "localNetworkRenameInput")
        compare(input.text, "<b>Family</b>")
        input.text = "  Work room  "
        compare(fakeController.lastAction, "")
        dialog.accept()
        compare(fakeController.lastAction, "rename")
        compare(fakeController.receivedId, "network-1")
        compare(fakeController.receivedName, "Work room")
        fakeController.lastAction = ""
        rename.clicked()
        input.text = "   "
        dialog.accept()
        compare(fakeController.lastAction, "")
        rename.clicked()
        input.text = "Discard this name"
        dialog.reject()
        compare(fakeController.lastAction, "")
        rename.clicked()
        fakeController.sourceBinding = "another-operator-key"
        verify(!dialog.visible, "A rename draft must not cross source bindings")
        fakeController.networks = [network(false)]
        wait(0)
        verify(!findChild(page, "localNetworkRename_network-1").visible)
    }

    function test_nullOperatorCapsNeverClaimUnlimited() {
        fakeController.limitsKnown = true
        fakeController.tariffExempt = false
        fakeController.savedMembershipLimit = -1
        fakeController.ownedRoomLimit = -1
        fakeController.savedMemberships = 2
        fakeController.ownedRooms = 1
        const saved = findChild(page, "localNetworkSavedLimit").text
        const owned = findChild(page, "localNetworkOwnedLimit").text
        verify(saved.includes("2"))
        verify(owned.includes("1"))
        verify(!saved.includes("unlimited") && !saved.includes("No tariff limit"))
        verify(!owned.includes("unlimited") && !owned.includes("No tariff limit"))
    }

    function test_quotasCountSavedRoomsAndOwnershipSeparately() {
        fakeController.limitsKnown = true
        fakeController.savedMemberships = 2
        fakeController.savedMembershipLimit = 3
        fakeController.ownedRooms = 1
        fakeController.ownedRoomLimit = 2
        findChild(page, "localNetworkName").text = "Work"
        findChild(page, "localNetworkJoinInvite").text = "invitation"
        verify(findChild(page, "localNetworkSavedLimit").text.includes("2"))
        verify(findChild(page, "localNetworkSavedLimit").text.includes("3"))
        verify(findChild(page, "localNetworkOwnedLimit").text.includes("1"))
        verify(findChild(page, "localNetworkOwnedLimit").text.includes("2"))
        verify(findChild(page, "localNetworkCreate").enabled)
        verify(findChild(page, "localNetworkJoin").enabled)
        fakeController.ownedRooms = 2
        verify(!findChild(page, "localNetworkCreate").enabled)
        verify(findChild(page, "localNetworkJoin").enabled,
               "The ownership quota must not prevent joining a room")
        fakeController.ownedRooms = 1
        fakeController.savedMemberships = 3
        verify(!findChild(page, "localNetworkCreate").enabled)
        verify(!findChild(page, "localNetworkJoin").enabled)
        verify(findChild(page, "localNetworkLimitHint").visible)
        const inactive = network(false)
        inactive.active = false
        fakeController.networks = [inactive]
        wait(0)
        verify(findChild(page, "localNetworkActive_network-1").enabled,
               "Saved-room limits must not block activating an existing membership")
        compare(fakeController.savedMemberships, 3,
                "Deactivation does not free a saved membership")
    }

    function test_ownServerIgnoresTariffCapsAndLegacyLimitsStayUnknown() {
        fakeController.limitsKnown = true
        fakeController.savedMembershipLimit = 0
        fakeController.ownedRoomLimit = 0
        fakeController.savedMemberships = 5
        fakeController.ownedRooms = 4
        useOwnSource()
        findChild(page, "localNetworkName").text = "Own room"
        findChild(page, "localNetworkJoinInvite").text = "own-invitation"
        verify(page.tariffExempt)
        verify(!page.savedLimitReached)
        verify(!page.ownedLimitReached)
        verify(findChild(page, "localNetworkCreate").enabled)
        verify(findChild(page, "localNetworkJoin").enabled)
        verify(!findChild(page, "localNetworkLimitHint").visible)
        fakeController.ownSource = false
        fakeController.sourceBinding = "operator"
        fakeController.limitsKnown = false
        const legacyMember = network(false)
        legacyMember.id = "other"
        legacyMember.active = false
        fakeController.networks = [network(true), legacyMember]
        wait(0)
        compare(page.savedMemberships, 2)
        compare(page.ownedRooms, 1)
        verify(!page.savedLimitReached)
        verify(!page.ownedLimitReached)
        verify(!findChild(page, "localNetworkLimitHint").visible)
    }

    function test_onlineCountRequiresKnownPresenceAndProtocolLimitsAreUpfront() {
        const item = network(true)
        fakeController.networks = [item]
        wait(0)
        const unknown = findChild(page, "localNetworkMembers_network-1")
        verify(unknown.text.includes("2"))
        verify(!unknown.text.includes("0"), "Unknown presence must not be presented as zero online")
        item.onlineStatusKnown = true
        item.onlineMembers = 1
        fakeController.networks = [item]
        wait(0)
        verify(findChild(page, "localNetworkMembers_network-1").text.includes("1"))
        const protocol = findChild(page, "localNetworkProtocolHint")
        verify(protocol.text.includes("WireGuard"))
        verify(protocol.text.includes("AmneziaWG"))
        verify(protocol.text.includes("Hysteria2"))
        verify(protocol.text.includes("Xray"))
        verify(findChild(page, "localNetworkGamesHint").visible)
        verify(!findChild(page, "localNetworkIntroduction").text.includes("Premium"))
    }

    function test_ownerActionsRequireConfirmationAndNeverKickSelf() {
        fakeController.networks = [network(true)]
        wait(0)
        verify(!findChild(page, "localNetworkKick_mine").visible)
        verify(findChild(page, "localNetworkKick_other").visible)
        verify(!findChild(page, "localNetworkLeave_network-1").visible)
        const dialog = findChild(page, "localNetworkConfirmation")
        findChild(page, "localNetworkKick_other").clicked()
        compare(fakeController.lastAction, "")
        compare(dialog.action, "kick")
        dialog.accept()
        compare(fakeController.lastAction, "kick")
        compare(fakeController.receivedId, "network-1")
        compare(fakeController.receivedMember, "other")
        fakeController.lastAction = ""
        findChild(page, "localNetworkRotate_network-1").clicked()
        compare(fakeController.lastAction, "")
        dialog.reject()
        compare(fakeController.lastAction, "")
        findChild(page, "localNetworkClose_network-1").clicked()
        compare(fakeController.lastAction, "")
        dialog.accept()
        compare(fakeController.lastAction, "close")
    }

    function useOwnSource() {
        fakeController.sourceLabel = "<b>Home WG</b>"
        fakeController.ownEntryCode = "own-entry"
        fakeController.ownSource = true
        fakeController.sourceBinding = "own-key-1"
    }

    function test_ownSourceUsesOnlyItsEntryAndClearsPastedInvitation() {
        findChild(page, "localNetworkName").text = "Old source name"
        findChild(page, "localNetworkJoinInvite").text = "old-source-invitation"
        useOwnSource()
        wait(0)
        compare(findChild(page, "localNetworkName").text, "")
        compare(findChild(page, "localNetworkJoinInvite").text, "")
        compare(page.entryOptions.length, 1)
        compare(page.entryOptions[0].code, "own-entry")
        const label = findChild(page, "localNetworkSourceLabel")
        verify(label.text.includes("<b>Home WG</b>"))
        compare(label.textFormat, Text.PlainText)
        findChild(page, "localNetworkName").text = "Own family"
        findChild(page, "localNetworkCreate").clicked()
        compare(fakeController.receivedEntry, "own-entry")
        findChild(page, "localNetworkJoinInvite").text = "same-server-old-key"
        fakeController.sourceBinding = "own-key-2"
        compare(findChild(page, "localNetworkJoinInvite").text, "")
        fakeController.ownEntryCode = ""
        wait(0)
        compare(page.entryOptions.length, 0)
        verify(!findChild(page, "localNetworkCreate").enabled)
    }

    function test_ownPendingAndExpiredRoutesDoNotClaimUsableAccess() {
        useOwnSource()
        findChild(page, "localNetworkName").text = "Own family"
        findChild(page, "localNetworkJoinInvite").text = "own-invitation"
        verify(findChild(page, "localNetworkJoin").enabled)
        fakeController.routeUpdatePending = true
        verify(!findChild(page, "localNetworkJoin").enabled)
        verify(!findChild(page, "localNetworkCreate").enabled)
        fakeController.routeUpdatePending = false
        fakeController.routesExpired = true
        verify(!findChild(page, "localNetworkJoin").enabled)
        fakeController.routesExpired = false
        fakeController.enabled = false
        verify(findChild(page, "localNetworkSourceHint").text.includes("WireGuard"))
    }

    function test_ownLayoutAllLanguages_data() {
        return test_layoutAllLanguages_data()
    }

    function test_ownLayoutAllLanguages(data) {
        if (languageDriver === null) skip("The isolated language test driver is required")
        languageDriver.preferences.language = data.language
        useOwnSource()
        const item = network(true)
        item.entryCode = "own-entry"
        fakeController.networks = [item]
        fakeController.invite = "own-local-network-test-invitation-".repeat(8)
        wait(0)
        verify(waitForRendering(page), "Own source layout must render")
        const scroll = findChild(page, "localNetworkScroll")
        scroll.contentItem.contentY = 0
        compare(scroll.contentWidth, scroll.availableWidth)
        for (const name of ["localNetworkSourceLabel", "localNetworkEntry", "localNetworkInvite",
                            "localNetworkSavedLimit", "localNetworkOwnedLimit", "localNetworkActive_network-1",
                            "localNetworkEntryHint_network-1", "localNetworkClose_network-1"]) {
            const child = findChild(page, name)
            const position = child.mapToItem(page, 0, 0)
            verify(position.x >= 0 && position.x + child.width <= page.width,
                name + " must fit own source in " + data.language)
        }
        if (languageDriver.screenshotsEnabled()) {
            wait(20)
            verify(languageDriver.saveScreenshot(page, "own-local-network-create-" + data.language + ".png"))
            scroll.contentItem.contentY = Math.max(0, scroll.contentHeight - scroll.availableHeight)
            wait(20)
            verify(languageDriver.saveScreenshot(page, "own-local-network-members-" + data.language + ".png"))
        }
    }

    function test_memberCanLeaveAndRequiredEntryIsExplicit() {
        fakeController.networks = [network(false)]
        wait(0)
        verify(!findChild(page, "localNetworkClose_network-1").visible)
        verify(!findChild(page, "localNetworkRotate_network-1").visible)
        verify(!findChild(page, "localNetworkKick_other").visible)
        const hint = findChild(page, "localNetworkEntryHint_network-1")
        verify(hint.text.includes("Test entry A"))
        verify(hint.text.includes("WireGuard"))
        const title = findChild(page, "localNetworkTitle_network-1")
        compare(title.text, "<b>Family</b>")
        compare(title.textFormat, Text.PlainText)
        findChild(page, "localNetworkLeave_network-1").clicked()
        compare(fakeController.lastAction, "")
        findChild(page, "localNetworkConfirmation").accept()
        compare(fakeController.lastAction, "leave")
        compare(fakeController.receivedId, "network-1")
    }

    function test_contentFitsFixedWindowWithLongNamesAndInvitation() {
        fakeController.invite = "test-invitation-".repeat(80)
        const item = network(true)
        item.name = "Long network name ".repeat(10)
        fakeController.networks = [item]
        wait(0)
        verify(waitForRendering(page), "Long content must complete its layout/render pass")
        const scroll = findChild(page, "localNetworkScroll")
        compare(scroll.contentWidth, scroll.availableWidth)
        for (const name of ["localNetworkName", "localNetworkEntry", "localNetworkJoinInvite",
                            "localNetworkInvite", "localNetworkTitle_network-1"]) {
            const child = findChild(page, name)
            const position = child.mapToItem(page, 0, 0)
            verify(position.x >= 0, name + " must not cross the left edge")
            verify(position.x + child.width <= page.width, name + " must not cross the right edge: x="
                + position.x + ", width=" + child.width + ", page=" + page.width)
        }
    }

    function test_layoutAllLanguages_data() {
        return ["ru", "en", "de", "fr", "hi", "zh", "es"].map(function(language) {
            return {tag: language, language: language}
        })
    }

    function test_layoutAllLanguages(data) {
        if (languageDriver === null) skip("The isolated language test driver is required")
        languageDriver.preferences.language = data.language
        fakeController.networks = [network(true)]
        fakeController.invite = "local-network-test-invitation-".repeat(8)
        wait(0)
        const scroll = findChild(page, "localNetworkScroll")
        scroll.contentItem.contentY = 0
        compare(scroll.contentWidth, scroll.availableWidth)
        for (const name of ["localNetworkCreate", "localNetworkJoin", "localNetworkInvite",
                            "localNetworkSavedLimit", "localNetworkOwnedLimit", "localNetworkActive_network-1",
                            "localNetworkMembers_network-1", "localNetworkRename_network-1",
                            "localNetworkTitle_network-1", "localNetworkEntryHint_network-1",
                            "localNetworkRotate_network-1", "localNetworkClose_network-1"]) {
            const child = findChild(page, name)
            const position = child.mapToItem(page, 0, 0)
            verify(position.x >= 0, name + " must keep the left edge: " + data.language)
            verify(position.x + child.width <= page.width,
                name + " must keep the right edge: " + data.language)
        }
        if (languageDriver.screenshotsEnabled()) {
            wait(20)
            verify(languageDriver.saveScreenshot(page, "local-network-create-" + data.language + ".png"))
            scroll.contentItem.contentY = Math.max(0, scroll.contentHeight - scroll.availableHeight)
            wait(20)
            verify(languageDriver.saveScreenshot(page, "local-network-members-" + data.language + ".png"))
        }
    }
}
