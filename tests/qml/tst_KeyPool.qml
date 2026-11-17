import QtQuick
import QtTest
import Devour

// No service, network or disk. Synthetic metadata exercises the complete UI boundary.
TestCase {
    id: testCase
    name: "SavedKeyPool"
    when: windowShown
    width: 440
    height: 800
    visible: true
    readonly property var languageDriver: typeof languageTestDriver !== "undefined"
        ? languageTestDriver : null

    QtObject {
        id: pool
        property var keys: []
        property bool busy: false
        property bool available: true
        property string error: ""
        property int imports: 0
        property string receivedServer: ""
        property string receivedLabel: ""
        property string receivedMetadata: ""
        property string receivedConfiguration: ""
        property bool acceptsImport: true
        function importWireGuardKey(text, metadata, serverId, label) {
            imports += 1
            receivedServer = serverId
            receivedLabel = label
            receivedMetadata = metadata
            receivedConfiguration = text
            return acceptsImport
        }
        function importKey(text, serverId, label) {
            imports += 1
            receivedServer = serverId
            receivedLabel = label
            receivedConfiguration = text
            return acceptsImport
        }
        function importFile(file, serverId, label) {
            imports += 1
            receivedServer = serverId
            receivedLabel = label
            return acceptsImport
        }
        function importQrImage(file, serverId, label) {
            imports += 1
            receivedServer = serverId
            receivedLabel = label
            return acceptsImport
        }
        function renameKey(id, label) { receivedLabel = label; return true }
        function renameServer(id, label) { receivedLabel = label; return true }
    }
    QtObject {
        id: controller
        property var keyPool: pool
        property var entryServers: [{ code: "operator", displayName: "Service", city: "" }]
        property string exitRegion: "de"
        property var exits: ({ available: false })
        property bool busy: false
        property bool canDisconnect: false
        property bool poolConnectionPending: false
        property bool poolSourceActive: false
        property string selectedPoolServerLabel: "Synthetic server"
        property int connects: 0
        property int deletes: 0
        property int returns: 0
        property int exitSelections: 0
        property string connectedKey: ""
        function connectPoolKey(id) { connects += 1; connectedKey = id; return !canDisconnect }
        function removePoolKey(id) { deletes += 1; return !canDisconnect }
        function removePoolServer(id) { deletes += 1; return !canDisconnect }
        function useOperatorProfile() { returns += 1; poolSourceActive = false; return true }
        function selectExit(code) { exitSelections += 1 }
        function setEntryPool(codes) { return !poolSourceActive }
        function setManagedProtocolPin(code) { return !poolSourceActive }
    }
    RouteSettings {
        id: route
        applicationController: controller
        connectionLocked: controller.canDisconnect
    }
    ServersPage {
        id: servers
        anchors.fill: parent
        routeSettings: route
    }
    CustomServerDialog {
        id: importer
        keyPool: pool
    }
    function key(server, keyId, label) {
        return { serverId: server, keyId: keyId, label: label,
            serverLabel: "Synthetic " + server, protocol: "vmess" }
    }
    function init() {
        failOnWarning(/(TypeError|ReferenceError|Unable to assign|Binding loop)/)
        if (languageDriver !== null) languageDriver.resetFixture()
        pool.keys = [key("a", "a1", "First"), key("a", "a2", "Second"), key("b", "b1", "Third")]
        pool.busy = false
        pool.available = true
        pool.error = ""
        pool.imports = 0
        pool.acceptsImport = true
        pool.receivedMetadata = ""
        pool.receivedConfiguration = ""
        findChild(importer, "poolNativeWireGuard").checked = false
        controller.canDisconnect = false
        controller.busy = false
        controller.poolConnectionPending = false
        controller.poolSourceActive = false
        controller.connects = 0
        controller.deletes = 0
        controller.returns = 0
        controller.exitSelections = 0
        servers.poolActionRejected = false
        servers.showPool = true
        // The pool model and disabled-state bindings schedule nested layout
        // polish. Geometry assertions must observe the completed frame.
        verify(waitForPolish(servers.Window.window))
    }
    function cleanup() { importer.close() }

    function test_groupsKeysAndConnectsOnlyExplicitKey() {
        compare(servers.poolGroups.length, 2)
        compare(servers.poolGroups[0].keys.length, 2)
        compare(servers.poolGroups[1].keys.length, 1)
        const button = findChild(servers, "connectSavedPoolKey")
        verify(button !== null && button.enabled)
        button.clicked()
        compare(controller.connects, 1)
        compare(controller.connectedKey, "a1")
        compare(controller.exitSelections, 0)
        compare(controller.deletes, 0)
    }
    function test_connectedAndStagingBlockSourceSwitches() {
        const button = findChild(servers, "connectSavedPoolKey")
        controller.canDisconnect = true
        compare(button.enabled, false)
        controller.canDisconnect = false
        controller.poolConnectionPending = true
        compare(button.enabled, false)
        compare(controller.connects, 0)
        compare(controller.deletes, 0)
    }
    function test_connectedTunnelStillAllowsAddingKeys() {
        const add = findChild(servers, "addSavedPoolKey")
        controller.canDisconnect = true
        verify(add.enabled)
        compare(findChild(servers, "connectSavedPoolKey").enabled, false)
        controller.canDisconnect = false
        controller.busy = true
        compare(add.enabled, false)
        controller.busy = false
        controller.poolConnectionPending = true
        compare(add.enabled, false)
    }
    function test_localSourceHasNoOperatorExitOrProtocolSelection() {
        controller.poolSourceActive = true
        compare(route.ownServersOnly, true)
        compare(route.protocolCustomizationAvailable, false)
        verify(route.exitSummary.includes("Synthetic server"))
        compare(route.applyManagedProtocolPin(), true)
        compare(controller.exitSelections, 0)
        servers.showPool = false
        const button = findChild(servers, "useSubscriptionProfile")
        verify(button !== null && button.visible && button.enabled)
        button.clicked()
        compare(controller.returns, 1)
        compare(controller.poolSourceActive, false)
        compare(controller.connects, 0)
    }
    function test_importIsExplicitAndClearsInputAfterSave() {
        importer.serverId = "a"
        importer.serverLabel = "Synthetic a"
        importer.pastedText = "synthetic offline test input"
        findChild(importer, "poolKeyLabel").text = "Optional name"
        compare(pool.imports, 0)
        importer.addText()
        compare(pool.imports, 1)
        compare(pool.receivedServer, "a")
        compare(pool.receivedLabel, "Optional name")
        compare(importer.pastedText, "")
        verify(importer.imported)
    }
    function test_fixedWindowKeepsPaneAndButtonsInsideMargins() {
        const add = findChild(servers, "addSavedPoolKey")
        const point = add.mapToItem(servers, 0, 0)
        verify(point.x >= 20)
        verify(point.x + add.width <= 420)
        verify(point.y >= 0 && point.y + add.height <= 800)
        compare(servers.width, 440)
        compare(servers.height, 800)
    }
    function test_existingConfigurationUsesSavedKeyImportWithoutInstallerMetadata_data() {
        return [
            {tag: "WireGuard", input: "[Interface]\n# synthetic WireGuard configuration\n[Peer]"},
            {tag: "AmneziaWG", input: "[Interface]\nJc = 4\n# synthetic AmneziaWG configuration\n[Peer]"},
            {tag: "Amnezia key", input: "vpn://synthetic-offline-payload"}
        ]
    }
    function test_existingConfigurationUsesSavedKeyImportWithoutInstallerMetadata(data) {
        importer.serverId = "existing-server"
        importer.pastedText = data.input
        findChild(importer, "poolKeyLabel").text = "Existing server"
        verify(!importer.nativeWireGuard)
        verify(!findChild(importer, "poolWireGuardMetadata").visible)
        verify(findChild(importer, "addPoolKey").enabled)
        importer.addText()
        compare(pool.imports, 1)
        compare(pool.receivedConfiguration, data.input)
        compare(pool.receivedMetadata, "")
        compare(pool.receivedServer, "existing-server")
        compare(pool.receivedLabel, "Existing server")
        compare(importer.pastedText, "")
        verify(importer.imported)
    }
    function test_existingConfigurationOffersTextFileAndQrImports() {
        const accepted = findChild(importer, "poolAcceptedFormats").text
        verify(accepted.includes("WireGuard"))
        verify(accepted.includes("AmneziaWG"))
        verify(accepted.includes("vpn://"))
        verify(accepted.includes(".conf"))
        const fileDialog = findChild(importer, "poolKeyFileDialog")
        verify(fileDialog !== null)
        verify(fileDialog.nameFilters[0].includes("*.conf"))
        verify(fileDialog.nameFilters[0].includes("*.txt"))
        verify(findChild(importer, "importPoolKeyFile").enabled)
        verify(findChild(importer, "importPoolQrFile").enabled)
        pool.busy = true
        verify(!findChild(importer, "importPoolKeyFile").enabled)
        verify(!findChild(importer, "importPoolQrFile").enabled)
        pool.busy = false
        pool.available = false
        verify(!findChild(importer, "importPoolKeyFile").enabled)
        verify(!findChild(importer, "importPoolQrFile").enabled)
    }
    function test_failedExistingConfigurationRetainsInputForCorrection() {
        importer.pastedText = "[Interface]\n# synthetic invalid configuration"
        pool.acceptsImport = false
        pool.error = "key_rejected"
        importer.addText()
        compare(pool.imports, 1)
        verify(!importer.imported)
        compare(importer.pastedText, "[Interface]\n# synthetic invalid configuration")
        verify(importer.failureText.length > 0)
        verify(!importer.failureText.includes("synthetic invalid configuration"))
    }
    function test_fileAndQrImportClearPrivateTextAfterSave_data() {
        return [
            {tag: "configuration file", dialogName: "poolKeyFileDialog"},
            {tag: "QR image", dialogName: "poolQrFileDialog"}
        ]
    }
    function test_fileAndQrImportClearPrivateTextAfterSave(data) {
        importer.serverId = "existing-server"
        importer.pastedText = "synthetic private text"
        findChild(importer, "poolWireGuardMetadata").text = "synthetic metadata"
        findChild(importer, "poolKeyLabel").text = "Existing server"
        findChild(importer, data.dialogName).accepted()
        compare(pool.imports, 1)
        compare(pool.receivedServer, "existing-server")
        compare(pool.receivedLabel, "Existing server")
        verify(importer.imported)
        compare(importer.pastedText, "")
        compare(findChild(importer, "poolWireGuardMetadata").text, "")
    }
    function test_configurationRefusalHasSpecificPrivateSafeMessage_data() {
        return [
            "wg_invalid_config", "wg_too_large", "wg_sections", "wg_multiple_peers",
            "wg_commands_forbidden", "wg_table_forbidden", "wg_save_config_forbidden",
            "wg_fwmark_forbidden", "wg_unknown_field", "wg_duplicate_field",
            "wg_split_routes_unsupported", "wg_dns_required", "awg_unsupported_field",
            "awg_invalid_parameters", "vpn_invalid_payload", "vpn_unsupported_container",
            "vpn_multiple_configs", "protocol_unavailable", "file_rejected", "qr_rejected"
        ].map(function(code) { return {tag: code, code: code} })
    }
    function test_configurationRefusalHasSpecificPrivateSafeMessage(data) {
        importer.pastedText = "synthetic private input never echoed"
        importer.attempted = true
        pool.error = "key_rejected"
        const genericMessage = importer.failureText
        pool.error = data.code
        verify(importer.failureText.length > 0)
        verify(importer.failureText !== genericMessage)
        verify(!importer.failureText.includes("synthetic private input"))
        verify(!importer.failureText.includes(data.code))
        compare(pool.imports, 0)
    }
    function test_nativeWireGuardRequiresPublicSettingsAndKeepsSourcesSeparate() {
        const choice = findChild(importer, "poolNativeWireGuard")
        const settings = findChild(importer, "poolWireGuardMetadata")
        choice.checked = true
        importer.serverId = "own-server"
        importer.pastedText = "[Interface]\n# synthetic configuration"
        verify(!findChild(importer, "addPoolKey").enabled)
        importer.addText()
        compare(pool.imports, 0)
        settings.text = '{"version":1,"deploymentId":"synthetic-public-metadata"}'
        findChild(importer, "poolKeyLabel").text = "My WG device"
        verify(findChild(importer, "addPoolKey").enabled)
        verify(!findChild(importer, "importPoolKeyFile").enabled)
        verify(!findChild(importer, "importPoolQrFile").enabled)
        importer.addText()
        compare(pool.imports, 1)
        verify(pool.receivedConfiguration.startsWith("[Interface]"))
        verify(pool.receivedMetadata.includes("deploymentId"))
        compare(pool.receivedServer, "own-server")
        compare(pool.receivedLabel, "My WG device")
        compare(settings.text, "")
        compare(importer.pastedText, "")
    }

    function test_nativeInputClearsWhenDialogClosesOrFormatChanges() {
        importer.open()
        tryCompare(importer, "opened", true)
        const choice = findChild(importer, "poolNativeWireGuard")
        const settings = findChild(importer, "poolWireGuardMetadata")
        choice.checked = true
        importer.pastedText = "synthetic private input"
        settings.text = "synthetic public settings"
        choice.checked = false
        choice.toggled()
        compare(importer.pastedText, "")
        compare(settings.text, "")
        choice.checked = true
        importer.pastedText = "synthetic private input"
        settings.text = "synthetic public settings"
        importer.close()
        tryCompare(importer, "visible", false)
        compare(importer.pastedText, "")
        compare(settings.text, "")
    }

    function test_nativeImportFitsAllLanguages_data() {
        return ["ru", "en", "de", "fr", "hi", "zh", "es"].map(function(language) {
            return {tag: language, language: language}
        })
    }

    function test_nativeImportFitsAllLanguages(data) {
        if (languageDriver === null) skip("The isolated language driver is required")
        languageDriver.preferences.language = data.language
        importer.open()
        tryCompare(importer, "opened", true)
        findChild(importer, "poolNativeWireGuard").checked = true
        importer.pastedText = "synthetic-offline-input-".repeat(40)
        findChild(importer, "poolWireGuardMetadata").text = '{"public":"' + "synthetic".repeat(30) + '"}'
        wait(0)
        verify(waitForRendering(importer.contentItem), "Native import must finish layout")
        for (const name of ["poolNativeWireGuard", "poolKeyInput", "poolWireGuardMetadata", "addPoolKey"]) {
            const child = findChild(importer, name)
            const position = child.mapToItem(importer.contentItem, 0, 0)
            verify(position.x >= 0 && position.x + child.width <= importer.width,
                name + " must fit native import in " + data.language)
        }
        if (languageDriver.screenshotsEnabled()) {
            const scroll = findChild(importer, "poolImportScroll")
            scroll.contentItem.contentY = 0
            wait(20)
            verify(languageDriver.saveScreenshot(importer.contentItem, "own-wg-import-top-" + data.language + ".png"))
            scroll.contentItem.contentY = Math.max(0, scroll.contentHeight - scroll.availableHeight)
            wait(20)
            verify(languageDriver.saveScreenshot(importer.contentItem, "own-wg-import-bottom-" + data.language + ".png"))
        }
    }
    function test_rejectedImportIsVisibleWithoutEchoingKey() {
        importer.attempted = true
        pool.error = "import_rejected"
        verify(importer.failureText.length > 0)
        verify(importer.failureText.indexOf("synthetic offline test input") < 0)
        compare(pool.imports, 0)
    }
}
