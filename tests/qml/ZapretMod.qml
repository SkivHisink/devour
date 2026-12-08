import QtQuick
import QtQuick.Dialogs
import QtTest
import Devour

TestCase {
    name: "ZapretMod"
    width: 440
    height: 760
    visible: true
    when: windowShown

    FontLoader {
        id: applicationUiFont
        source: Qt.platform.os === "windows" ? "file:///C:/Windows/Fonts/segoeui.ttf" : ""
    }

    readonly property var zapretManifest: ({
        name: "Zapret", repository: "devour/zapret", version: "1.0.0", revision: "aabbccdd",
        providesMcp: false, providesZapret: true,
    })
    readonly property var mcpManifest: ({
        name: "Diagnostics", repository: "devour/mcp", version: "1.1.0", revision: "00112233",
        providesMcp: true, providesZapret: false,
    })

    QtObject {
        id: manager
        property var installed: []
        property string requestedMcpProvider: ""
        readonly property bool busy: false
        readonly property string error: ""
        readonly property bool agentAvailable: true
        property string mcpProvider: ""
        function setMcpProvider(repository, enabled) {
            requestedMcpProvider = repository
            mcpProvider = enabled ? repository : ""
        }
    }

    QtObject {
        id: controller
        property bool supported: true
        property bool running: false
        property bool busy: false
        property string directory: ""
        property var profileOptions: []
        property string selectedProfile: ""
        property string activeProfile: ""
        property string activeArguments: ""
        readonly property bool applyPending: running && selectedProfile.length > 0
            && (selectedProfile !== activeProfile || profileArgumentsText(selectedProfile) !== activeArguments)
        property string error: ""
        property string requestedFolder: ""
        property var argumentsByProfile: ({})
        property int applyCount: 0
        property string checkUrl: ""
        property string checkState: "unconfigured"
        property int checkStatusCode: 0
        property int checkSamples: 0
        property int checkSuccesses: 0
        readonly property int checkSampleTarget: 3
        property bool tuningRequiresAdmin: false
        property bool tuning: false
        property int tuningIndex: 0
        property int tuningTotal: 0
        property int tuningBestSuccesses: 0
        property string tuningState: ""
        readonly property bool canTune: supported && !busy && !tuning && !tuningRequiresAdmin
            && checkUrl.length > 0 && profileOptions.length > 0
        function chooseDirectory(url) {
            requestedFolder = String(url)
            directory = "C:/Local/Zapret"
            profileOptions = [
                { id: "general.bat", name: "general.bat", custom: false },
                { id: "general (ALT).bat", name: "general (ALT).bat", custom: false },
            ]
            argumentsByProfile = { "general.bat": "--wf-tcp=443", "general (ALT).bat": "--wf-tcp=80" }
        }
        function selectProfile(profileId) { selectedProfile = profileId }
        function start() {
            activeProfile = selectedProfile
            activeArguments = profileArgumentsText(selectedProfile)
            running = true
        }
        function stop() {
            activeProfile = ""
            activeArguments = ""
            running = false
        }
        function applyProfile() {
            ++applyCount
            start()
        }
        function setCheckUrl(value) {
            const address = value.trim()
            if (address.length > 0 && !address.startsWith("https://")) {
                error = "check_url"
                return false
            }
            checkUrl = address
            checkState = address.length > 0 ? (running ? "checking" : "idle") : "unconfigured"
            checkStatusCode = 0
            checkSamples = 0
            checkSuccesses = 0
            error = ""
            return true
        }
        function tuneProfiles() {
            tuningIndex = 1
            tuningTotal = profileOptions.length
            tuningState = "testing"
            tuning = true
        }
        function cancelTuning() {
            tuningState = "cancelled"
            tuning = false
        }
        function profileArgumentsText(profileId) { return argumentsByProfile[profileId] || "" }
        function saveCustomProfile(profileId, name, argumentsText) {
            if (argumentsText === "invalid arguments") {
                error = "configuration"
                return false
            }
            const id = profileId || "custom:fixture"
            profileOptions = profileOptions.filter(profile => profile.id !== id).concat(
                [{ id: id, name: name, custom: true }])
            argumentsByProfile = Object.assign({}, argumentsByProfile, { [id]: argumentsText })
            selectedProfile = id
            error = ""
            return true
        }
    }

    ModsPage {
        id: page
        anchors.fill: parent
        mods: manager
        zapret: controller
    }

    function init() {
        failOnWarning(/(TypeError|ReferenceError|Unable to assign|Binding loop)/)
        if (Qt.platform.os === "windows") {
            tryCompare(applicationUiFont, "status", FontLoader.Ready)
            page.font.family = applicationUiFont.name
        }
        controller.supported = true
        controller.running = false
        controller.busy = false
        controller.directory = ""
        controller.profileOptions = []
        controller.selectedProfile = ""
        controller.activeProfile = ""
        controller.activeArguments = ""
        controller.error = ""
        controller.requestedFolder = ""
        controller.argumentsByProfile = ({})
        controller.applyCount = 0
        controller.checkUrl = ""
        controller.checkState = "unconfigured"
        controller.checkStatusCode = 0
        controller.checkSamples = 0
        controller.checkSuccesses = 0
        controller.tuningRequiresAdmin = false
        controller.tuning = false
        controller.tuningIndex = 0
        controller.tuningTotal = 0
        controller.tuningBestSuccesses = 0
        controller.tuningState = ""
        manager.requestedMcpProvider = ""
        manager.mcpProvider = ""
        manager.installed = [zapretManifest]
        findChild(page, "installedModsSearch").text = ""
    }

    function test_selectConfigAndManageZapretProcess() {
        const dialog = findChild(page, "zapretFolderDialog")
        const selectFolder = findChild(page, "chooseZapretFolderButton")
        const config = findChild(page, "zapretConfigSelector")
        const start = findChild(page, "startZapretButton")
        const stop = findChild(page, "stopZapretButton")
        const apply = findChild(page, "applyZapretProfileButton")
        const status = findChild(page, "zapretActiveProfile")
        const remove = findChild(page, "zapretRemoveModButton")
        verify(selectFolder.visible && selectFolder.enabled)
        verify(!config.visible)
        verify(!start.enabled)

        dialog.options = FolderDialog.DontUseNativeDialog
        mouseClick(selectFolder)
        tryCompare(dialog, "visible", true)
        dialog.selectedFolder = Qt.resolvedUrl(".")
        verify(String(dialog.selectedFolder).length > 0)
        dialog.accept()
        compare(controller.requestedFolder, String(dialog.selectedFolder))
        verify(config.visible)
        compare(config.count, 2)

        config.activated(1)
        compare(controller.selectedProfile, "general (ALT).bat")
        compare(config.currentIndex, 1)
        verify(start.enabled)
        mouseClick(start)
        verify(controller.running)
        verify(stop.visible)
        verify(!selectFolder.enabled && config.enabled && !remove.enabled)
        verify(!apply.enabled)
        compare(status.text, "Active profile · general (ALT).bat")

        config.activated(0)
        compare(controller.selectedProfile, "general.bat")
        compare(controller.activeProfile, "general (ALT).bat")
        verify(apply.enabled)
        controller.busy = true
        verify(!config.enabled && !apply.enabled && !stop.enabled)
        controller.busy = false
        verify(waitForPolish(page.Window.window))
        mouseClick(apply)
        compare(controller.applyCount, 1)
        compare(status.text, "Active profile · general.bat")
        verify(!apply.enabled)

        mouseClick(stop)
        verify(!controller.running)
        verify(selectFolder.enabled && config.enabled && remove.enabled)
    }

    function test_copyCreateAndEditCustomProfile() {
        controller.chooseDirectory("file:///C:/Local/Zapret")
        controller.selectProfile("general.bat")
        controller.start()
        const editor = findChild(page, "zapretProfileEditor")
        const newProfile = findChild(page, "newZapretProfileButton")
        const editProfile = findChild(page, "editZapretProfileButton")
        const apply = findChild(page, "applyZapretProfileButton")
        verify(!editProfile.visible)
        verify(waitForPolish(page.Window.window))
        mouseClick(newProfile)
        tryCompare(editor, "visible", true)
        const name = findChild(editor, "zapretProfileName")
        const args = findChild(editor, "zapretProfileArguments")
        const save = findChild(editor, "saveZapretProfileButton")
        compare(name.text, "")
        compare(args.text, "--wf-tcp=443")
        verify(!save.enabled)

        name.text = "My profile"
        args.text = "invalid arguments"
        mouseClick(save)
        verify(editor.visible)
        compare(editor.saveError, "This Zapret config could not be loaded.")
        compare(controller.profileOptions.length, 2)

        args.text = "--wf-tcp=80"
        mouseClick(save)
        tryCompare(editor, "visible", false)
        compare(controller.profileOptions.length, 3)
        compare(controller.selectedProfile, "custom:fixture")
        compare(controller.activeProfile, "general.bat")
        verify(apply.enabled)
        verify(waitForPolish(page.Window.window))
        mouseClick(apply)
        compare(controller.activeProfile, "custom:fixture")
        verify(!apply.enabled)

        verify(editProfile.visible)
        mouseClick(editProfile)
        tryCompare(editor, "visible", true)
        compare(name.text, "My profile")
        compare(args.text, "--wf-tcp=80")
        args.text = "--wf-tcp=443"
        mouseClick(save)
        tryCompare(editor, "visible", false)
        compare(controller.profileOptions.length, 3)
        compare(controller.selectedProfile, controller.activeProfile)
        verify(apply.enabled)
    }

    function test_createProfileWithoutBuiltInConfigs() {
        controller.directory = "C:/Local/Zapret"
        const editor = findChild(page, "zapretProfileEditor")
        const newProfile = findChild(page, "newZapretProfileButton")
        const config = findChild(page, "zapretConfigSelector")
        verify(newProfile.visible && newProfile.enabled)
        verify(!config.visible)
        verify(waitForPolish(page.Window.window))
        mouseClick(newProfile)
        tryCompare(editor, "visible", true)
        const name = findChild(editor, "zapretProfileName")
        const args = findChild(editor, "zapretProfileArguments")
        const save = findChild(editor, "saveZapretProfileButton")
        compare(args.text, "")
        name.text = "Custom"
        args.text = "--wf-tcp=443"
        mouseClick(save)
        tryCompare(editor, "visible", false)
        verify(config.visible)
        compare(config.count, 1)
        compare(controller.selectedProfile, "custom:fixture")
        verify(!controller.running)
    }

    function test_unsupportedPlatformAndMcpRemainIndependent() {
        controller.supported = false
        manager.installed = [mcpManifest, zapretManifest]
        compare(findChild(page, "zapretModCard").subtitle, "Zapret is available on Windows.")
        verify(!findChild(page, "chooseZapretFolderButton").visible)

        const mcp = findChild(page, "mcpModSwitch")
        verify(mcp.visible && mcp.enabled)
        mcp.accessibleActivate()
        compare(manager.requestedMcpProvider, "devour/mcp")
        verify(mcp.checked)

        manager.installed = [mcpManifest]
        tryVerify(() => !findChild(page, "zapretModCard"))
    }

    function test_showsConflictingProcessError() {
        controller.error = "already_running"
        const notice = findChild(page, "zapretErrorText")
        verify(notice.visible)
        verify(notice.text.startsWith("Zapret is already running."))
    }

    function test_configureCheckAndShowCurrentStatus() {
        const status = findChild(page, "zapretCheckStatus")
        const configure = findChild(page, "configureZapretCheckButton")
        const dialog = findChild(page, "zapretCheckSetup")
        const address = findChild(dialog, "zapretCheckAddress")
        const save = findChild(dialog, "saveZapretCheckAddressButton")
        const error = findChild(dialog, "zapretCheckSetupError")
        compare(status.text, "HTTPS check is off")
        verify(waitForPolish(page.Window.window))
        mouseClick(configure)
        tryCompare(dialog, "visible", true)
        compare(address.text, "")
        address.text = "http://check.example"
        mouseClick(save)
        verify(dialog.visible)
        verify(error.visible)
        compare(error.text, "Enter an HTTPS address without credentials or a fragment.")
        compare(controller.checkUrl, "")
        address.text = "https://check.example/status"
        verify(!error.visible)
        mouseClick(save)
        tryCompare(dialog, "visible", false)
        compare(controller.checkUrl, "https://check.example/status")
        compare(status.text, "HTTPS check pending")

        controller.chooseDirectory("file:///C:/Local/Zapret")
        controller.selectProfile("general.bat")
        controller.start()
        controller.checkState = "checking"
        compare(status.text, "Checking HTTPS · 0/3 complete")
        controller.checkSamples = 2
        controller.checkSuccesses = 1
        compare(status.text, "Checking HTTPS · 2/3 complete")
        controller.checkSamples = 3
        controller.checkSuccesses = 2
        controller.checkState = "intermittent"
        compare(status.text, "HTTPS intermittent · 2/3 succeeded")
        controller.checkStatusCode = 204
        controller.checkSuccesses = 3
        controller.checkState = "reachable"
        compare(status.text, "HTTPS stable · 3/3 succeeded")
        controller.checkStatusCode = 503
        controller.checkSuccesses = 0
        controller.checkState = "http_error"
        compare(status.text, "HTTPS · 0/3 succeeded · HTTP 503")
        controller.checkState = "unreachable"
        compare(status.text, "Site unavailable · 0/3 succeeded")
        compare(controller.activeProfile, "general.bat")
        compare(controller.applyCount, 0)

        verify(waitForPolish(page.Window.window))
        mouseClick(configure)
        tryCompare(dialog, "visible", true)
        compare(address.text, "https://check.example/status")
        address.text = ""
        mouseClick(save)
        tryCompare(dialog, "visible", false)
        compare(controller.checkUrl, "")
        compare(status.text, "HTTPS check is off")
        compare(controller.activeProfile, "general.bat")
    }

    function test_searchProfilesAndShowProgress() {
        const card = findChild(page, "zapretModCard")
        const tune = findChild(page, "zapretTuneButton")
        const notice = findChild(page, "zapretTuningStatus")
        const config = findChild(page, "zapretConfigSelector")
        const configureCheck = findChild(page, "configureZapretCheckButton")
        verify(!tune.visible)
        controller.chooseDirectory("file:///C:/Local/Zapret")
        verify(tune.visible && !tune.enabled)
        compare(notice.text, "Set an HTTPS address to compare profiles.")

        verify(controller.setCheckUrl("https://check.example/status"))
        controller.tuningRequiresAdmin = true
        verify(!tune.enabled)
        compare(notice.text, "Run Devour as administrator to compare profiles.")
        controller.tuningRequiresAdmin = false
        verify(tune.enabled && !notice.visible)
        verify(waitForPolish(page.Window.window))
        mouseClick(tune)
        verify(controller.tuning)
        compare(card.subtitle, "Checking profile 1 of 2")
        compare(tune.text, "Cancel profile search")
        verify(!config.enabled && !configureCheck.enabled)
        controller.tuningIndex = 2
        compare(card.subtitle, "Checking profile 2 of 2")

        verify(waitForPolish(page.Window.window))
        mouseClick(tune)
        verify(!controller.tuning && config.enabled)
        compare(notice.text, "Profile search cancelled.")

        verify(waitForPolish(page.Window.window))
        mouseClick(tune)
        verify(controller.tuning)
        controller.selectProfile("general (ALT).bat")
        controller.start()
        controller.tuningBestSuccesses = 3
        controller.tuningState = "selected"
        controller.tuning = false
        compare(config.currentIndex, 1)
        compare(findChild(page, "zapretActiveProfile").text, "Active profile · general (ALT).bat")
        compare(notice.text, "Profile applied · 3/3 checks passed")
        controller.tuningState = "no_winner"
        compare(notice.text, "No profile passed enough checks.")
        controller.tuningState = "failed"
        compare(notice.text, "Profile search could not finish.")
    }
}
