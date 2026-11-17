import QtQuick
import QtQuick.Window
import QtTest
import Devour

// This fake never connects, executes a command or changes the host network.
TestCase {
    id: testCase
    name: "SelfHostedInstallWizard"
    when: windowShown
    width: 440
    height: 800
    visible: true
    readonly property var languageDriver: typeof languageTestDriver !== "undefined"
        ? languageTestDriver : null

    QtObject {
        id: fakeInstaller
        property bool busy: false
        property bool awaitingHostKey: false
        property string fingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        property string target: "203.0.113.27:22"
        property string stage: ""
        property string error: ""
        property bool remoteMayHaveChanged: false
        property bool succeeded: false
        property int importedKeys: 0
        property string publicServerMetadata: ""
        property string prerequisite: ""
        property int starts: 0
        property int confirmations: 0
        property bool accepted: false
        property int cancels: 0
        property var request: ({})
        function start(ip, port, login, password, domain, vless, shadowsocks, vmess, trojan) {
            starts += 1
            request = { ip: ip, port: port, login: login, passwordLength: password.length,
                domain: domain, vless: vless, shadowsocks: shadowsocks, vmess: vmess, trojan: trojan }
            busy = true
            stage = "connection"
            awaitingHostKey = true
        }
        function startPreparedWireGuard(ip, port, login, password, isolation) {
            starts += 1
            request = { ip: ip, port: port, login: login, passwordLength: password.length,
                mode: "prepared_wireguard_lan", isolation: isolation }
            busy = true
            stage = "connection"
            awaitingHostKey = true
        }
        function confirmHostKey(accept) {
            confirmations += 1
            accepted = accept
            awaitingHostKey = false
            if (accept) stage = "authentication"
            else { busy = false; error = "host_key_rejected" }
        }
        function cancel() {
            cancels += 1
            busy = false
            awaitingHostKey = false
            error = "cancelled"
        }
        function reset() {
            busy = false
            awaitingHostKey = false
            stage = ""
            error = ""
            remoteMayHaveChanged = false
            succeeded = false
            importedKeys = 0
            publicServerMetadata = ""
            prerequisite = ""
        }
    }
    SelfHostedInstallDialog {
        id: dialog
        installer: fakeInstaller
    }
    function field(name) { return findChild(dialog, name) }
    function fillForm() {
        field("installerIp").text = "203.0.113.27"
        field("installerPassword").text = "offline-fake-password"
    }
    function init() {
        failOnWarning(/(TypeError|ReferenceError|Unable to assign|Binding loop)/)
        if (languageDriver !== null) {
            languageDriver.resetFixture()
            languageDriver.preferences.language = "en"
        }
        fakeInstaller.reset()
        fakeInstaller.starts = 0
        fakeInstaller.confirmations = 0
        fakeInstaller.cancels = 0
        fakeInstaller.accepted = false
        fakeInstaller.request = ({})
        dialog.sourceLocked = false
        dialog.storageAvailable = true
        dialog.open()
        tryCompare(dialog, "opened", true)
        // A translation switch can schedule another layout pass after the
        // drawer's opened signal. Wait for every item in its window to settle.
        verify(waitForPolish(dialog.contentItem.Window.window))
    }
    function cleanup() {
        fakeInstaller.busy = false
        dialog.close()
        tryCompare(dialog, "visible", false)
    }

    function test_defaultProtocolsAndExplicitStartClearPassword() {
        const start = field("startSelfHostedInstall")
        compare(start.enabled, false)
        compare(field("installerVless").checked, true)
        compare(field("installerShadowsocks").checked, true)
        compare(field("installerVmess").enabled, false)
        compare(field("installerTrojan").enabled, false)
        fillForm()
        compare(start.enabled, true)
        compare(fakeInstaller.starts, 0)
        start.clicked()
        compare(fakeInstaller.starts, 1)
        compare(fakeInstaller.request.ip, "203.0.113.27")
        compare(fakeInstaller.request.port, 22)
        compare(fakeInstaller.request.login, "root")
        verify(fakeInstaller.request.passwordLength > 0)
        compare(fakeInstaller.request.vless, true)
        compare(fakeInstaller.request.shadowsocks, true)
        compare(fakeInstaller.request.vmess, false)
        compare(fakeInstaller.request.trojan, false)
        compare(field("installerPassword").text, "")
        compare(fakeInstaller.confirmations, 0)
        dialog.startInstall()
        compare(fakeInstaller.starts, 1)
    }
    function test_preparedModeIsSeparateAndIsolationIsExplicit() {
        field("installerMode").currentIndex = 1
        compare(dialog.preparedWireGuard, true)
        compare(field("installerDefaultIsolation").checked, false)
        compare(field("installerDomain").visible, false)
        compare(field("installerVless").visible, false)
        fillForm()
        verify(dialog.formValid)
        dialog.startInstall()
        compare(fakeInstaller.request.mode, "prepared_wireguard_lan")
        compare(fakeInstaller.request.isolation, false)
        compare(field("installerPassword").text, "")
        compare(fakeInstaller.confirmations, 0)
        fakeInstaller.busy = false
        fakeInstaller.awaitingHostKey = false
        fakeInstaller.succeeded = true
        fakeInstaller.publicServerMetadata = '{"version":1,"deploymentId":"synthetic-public-id"}'
        tryCompare(field("installerPublicServerMetadata"), "visible", true)
        compare(field("installerPublicServerMetadata").text, fakeInstaller.publicServerMetadata)
        verify(field("copyInstallerPublicServerMetadata").visible)
        compare(fakeInstaller.importedKeys, 0)
    }
    function test_preparedPreflightExplainsGuardAndDoesNotExposeRemoteText() {
        field("installerMode").currentIndex = 1
        field("installerDefaultIsolation").checked = true
        fillForm()
        dialog.startInstall()
        compare(fakeInstaller.request.isolation, true)
        fakeInstaller.busy = false
        fakeInstaller.awaitingHostKey = false
        fakeInstaller.error = "preflight_rejected"
        fakeInstaller.prerequisite = "isolation_guard"
        verify(dialog.failureText.length > 0)
        compare(fakeInstaller.remoteMayHaveChanged, false)
        fakeInstaller.prerequisite = "raw private remote text"
        verify(dialog.failureText.indexOf("raw private remote text") < 0)
    }
    function test_tlsRequiresDomainAndRemovingItClearsSelections() {
        fillForm()
        field("installerDomain").text = "vpn.example.org"
        compare(field("installerVmess").enabled, true)
        compare(field("installerTrojan").enabled, true)
        field("installerVmess").checked = true
        field("installerTrojan").checked = true
        field("installerVless").checked = false
        field("installerShadowsocks").checked = false
        compare(dialog.formValid, true)
        field("installerDomain").text = " "
        compare(field("installerVmess").checked, false)
        compare(field("installerTrojan").checked, false)
        compare(dialog.formValid, false)
        field("installerDomain").text = "vpn.example.org"
        field("installerVmess").checked = true
        field("installerTrojan").checked = true
        dialog.startInstall()
        compare(fakeInstaller.request.domain, "vpn.example.org")
        compare(fakeInstaller.request.vless, false)
        compare(fakeInstaller.request.vmess, true)
        compare(fakeInstaller.request.trojan, true)
    }
    function test_lockStorageAndRootPortValidationBlockStart() {
        fillForm()
        dialog.sourceLocked = true
        compare(field("startSelfHostedInstall").enabled, false)
        dialog.startInstall()
        compare(fakeInstaller.starts, 0)
        dialog.sourceLocked = false
        dialog.storageAvailable = false
        dialog.startInstall()
        compare(fakeInstaller.starts, 0)
        dialog.storageAvailable = true
        field("installerSshPort").text = "0"
        compare(dialog.formValid, false)
        field("installerSshPort").text = "65536"
        compare(dialog.formValid, false)
        field("installerSshPort").text = "22"
        field("installerLogin").text = "operator"
        compare(dialog.formValid, false)
        field("installerLogin").text = "root"
        compare(dialog.formValid, true)
    }
    function test_hostFingerprintNeedsExplicitAcceptOrReject() {
        fillForm()
        dialog.startInstall()
        compare(field("installerHostTarget").text, fakeInstaller.target)
        compare(field("installerHostFingerprint").text, fakeInstaller.fingerprint)
        compare(field("acceptInstallerHostKey").visible, true)
        compare(fakeInstaller.confirmations, 0)
        field("rejectInstallerHostKey").clicked()
        compare(fakeInstaller.confirmations, 1)
        compare(fakeInstaller.accepted, false)
        compare(fakeInstaller.busy, false)
        compare(fakeInstaller.remoteMayHaveChanged, false)
        verify(dialog.failureText.length > 0)
        compare(field("installerPartialChanges").visible, false)
    }
    function test_acceptThenCancelDoesNotHideOrClaimRollback() {
        fillForm()
        dialog.startInstall()
        field("acceptInstallerHostKey").clicked()
        compare(fakeInstaller.accepted, true)
        compare(fakeInstaller.stage, "authentication")
        fakeInstaller.stage = "installation"
        fakeInstaller.remoteMayHaveChanged = true
        dialog.requestClose()
        compare(dialog.visible, true)
        compare(dialog.cancelConfirmation, true)
        compare(fakeInstaller.cancels, 0)
        field("continueInstallerInstallation").clicked()
        compare(dialog.cancelConfirmation, false)
        field("requestInstallerCancellation").clicked()
        field("confirmInstallerCancellation").clicked()
        compare(fakeInstaller.cancels, 1)
        compare(dialog.visible, true)
        compare(field("installerPartialChanges").visible, true)
        verify(dialog.failureText.length > 0)
        compare(fakeInstaller.starts, 1)
    }
    function test_successAndFailureAreDistinctAndNeverEchoErrorPayload() {
        fillForm()
        dialog.startInstall()
        fakeInstaller.awaitingHostKey = false
        fakeInstaller.busy = false
        fakeInstaller.error = "untrusted-remote-output-must-not-appear"
        verify(dialog.failureText.indexOf(fakeInstaller.error) < 0)
        fakeInstaller.error = "catalog_rejected"
        verify(dialog.failureText.includes("unavailable"))
        compare(field("installerPartialChanges").visible, false)
        fakeInstaller.remoteMayHaveChanged = true
        verify(dialog.failureText.includes("installed"))
        fakeInstaller.error = ""
        fakeInstaller.stage = "complete"
        fakeInstaller.remoteMayHaveChanged = true
        fakeInstaller.succeeded = true
        fakeInstaller.importedKeys = 2
        verify(field("installerOutcome").text.includes("2"))
        compare(field("installerPartialChanges").visible, false)
        dialog.requestClose()
        tryCompare(dialog, "visible", false)
    }
    function test_closeBeforeStartClearsPasswordAndFixedWindowScrolls() {
        fillForm()
        verify(waitForPolish(dialog.contentItem.Window.window))
        const scroll = field("selfHostedInstallScroll")
        compare(dialog.width, 440)
        verify(dialog.height <= 800)
        verify(scroll.width <= dialog.width)
        verify(scroll.contentHeight > 0)
        const start = field("startSelfHostedInstall")
        const point = start.mapToItem(dialog.contentItem, 0, 0)
        verify(point.x >= 20, "Start left edge: " + point.x)
        verify(point.x + start.width <= 420, "Start right edge: " + (point.x + start.width))
        const viewport = scroll.contentItem
        tryVerify(function() {
            viewport.contentY = viewport.originY + Math.max(0, viewport.contentHeight - viewport.height)
            const visiblePoint = start.mapToItem(dialog.contentItem, 0, 0)
            return visiblePoint.y >= 0 && visiblePoint.y + start.height <= dialog.height
        }, 5000, "The complete start button must be inside the drawer after scrolling to the end")
        dialog.requestClose()
        tryCompare(dialog, "visible", false)
        compare(field("installerPassword").text, "")
        compare(fakeInstaller.starts, 0)
    }
    function test_renderInstallerScreenshots() {
        if (typeof testDriver === "undefined")
            skip("Only the explicit offscreen screenshot harness writes PNG files")
        if (testDriver.homeScreenshotDirectory.length === 0)
            skip("Only the explicit offscreen screenshot harness writes PNG files")
        const scroll = field("selfHostedInstallScroll")
        fillForm()
        field("installerDomain").text = "vpn.example.org"
        wait(350)
        verify(testDriver.saveHomeScreenshot(dialog.contentItem.Window.window, "installer-form-top.png"))
        scroll.contentItem.contentY = Math.max(0, scroll.contentHeight - scroll.availableHeight)
        wait(350)
        verify(testDriver.saveHomeScreenshot(dialog.contentItem.Window.window, "installer-form-bottom.png"))
        dialog.startInstall()
        scroll.contentItem.contentY = 0
        wait(350)
        verify(testDriver.saveHomeScreenshot(dialog.contentItem.Window.window, "installer-fingerprint.png"))
        field("acceptInstallerHostKey").clicked()
        fakeInstaller.remoteMayHaveChanged = true
        fakeInstaller.cancel()
        wait(350)
        verify(testDriver.saveHomeScreenshot(dialog.contentItem.Window.window, "installer-interrupted.png"))
        fakeInstaller.error = ""
        fakeInstaller.stage = "complete"
        fakeInstaller.succeeded = true
        fakeInstaller.importedKeys = 2
        wait(350)
        verify(testDriver.saveHomeScreenshot(dialog.contentItem.Window.window, "installer-success.png"))
    }
    function test_preparedLayoutAllLanguages_data() {
        return ["ru", "en", "de", "fr", "hi", "zh", "es"].map(function(language) {
            return {tag: language, language: language}
        })
    }
    function test_preparedLayoutAllLanguages(data) {
        if (languageDriver === null) skip("The isolated language test driver is required")
        languageDriver.preferences.language = data.language
        field("installerMode").currentIndex = 1
        fillForm()
        waitForRendering(dialog.contentItem)
        const scroll = field("selfHostedInstallScroll")
        compare(dialog.width, 440)
        verify(dialog.height <= 800)
        compare(scroll.contentWidth, scroll.availableWidth)
        for (const name of ["installerMode", "installerIp", "installerPassword",
                            "installerDefaultIsolation", "startSelfHostedInstall"]) {
            const child = field(name)
            const position = child.mapToItem(dialog.contentItem, 0, 0)
            verify(position.x >= 0, name + " must keep the left edge in " + data.language)
            verify(position.x + child.width <= dialog.width,
                name + " must keep the right edge in " + data.language)
        }
        if (languageDriver.screenshotsEnabled()) {
            verify(languageDriver.saveScreenshot(dialog.contentItem,
                "installer-own-prepared-top-" + data.language + ".png"))
            scroll.contentItem.contentY = Math.max(0, scroll.contentHeight - scroll.availableHeight)
            waitForRendering(dialog.contentItem)
            verify(languageDriver.saveScreenshot(dialog.contentItem,
                "installer-own-prepared-bottom-" + data.language + ".png"))
        }
    }
}
