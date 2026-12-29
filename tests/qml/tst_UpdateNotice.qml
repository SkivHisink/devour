import QtQuick
import QtQuick.Controls.Basic
import QtTest
import Devour

TestCase {
    id: testCase
    name: "UpdateNotice"
    when: windowShown
    visible: true
    width: 440
    height: 800

    // The general QML test executable deliberately has no language driver.
    readonly property var languageDriver:
        typeof languageTestDriver !== "undefined" ? languageTestDriver : null

    Rectangle { anchors.fill: parent; color: Theme.background; z: -1 }

    Component {
        id: controllerComponent
        QtObject {
            property bool available: false
            property string version: "0.5.0"
            property bool busy: false
            property string errorCode: ""
            property bool canInstallMsi: false
            property string directDownloadName: ""
            property string installCommand: ""
            property string updateStatus: ""
            property int updatePercent: 0
            property int primaryCalls: 0
            function startMsiUpdate() { ++primaryCalls }
            function openDirectDownload() { ++primaryCalls; return openResult }
            property int openCalls: 0
            property bool openResult: true
            function openReleasePage() {
                ++openCalls
                return openResult
            }
        }
    }

    Component {
        id: noticeComponent
        UpdateNotice { x: 16; y: 16; width: 408 }
    }

    function fixture(properties) {
        const controller = createTemporaryObject(controllerComponent, testCase, properties || {})
        verify(controller !== null)
        const notice = createTemporaryObject(noticeComponent, testCase, {controller: controller})
        verify(notice !== null)
        return {controller: controller, notice: notice}
    }

    function test_availableNoticeWaitsForExplicitClick() {
        const f = fixture()
        compare(f.notice.visible, false)
        compare(f.controller.openCalls, 0)
        f.controller.available = true
        tryCompare(f.notice, "visible", true)
        compare(f.controller.openCalls, 0)
        const button = findChild(f.notice, "updateNoticeOpenButton")
        tryCompare(button, "enabled", true)
        mouseClick(button)
        compare(f.controller.openCalls, 1)
        compare(findChild(f.notice, "updateNoticeError").visible, false)
        f.controller.available = false
        tryCompare(f.notice, "visible", false)
        compare(f.controller.openCalls, 1)
    }

    function test_busyKeepsOfferVisibleAndDisablesAction() {
        const f = fixture({available: true, busy: true})
        compare(f.notice.visible, true)
        const button = findChild(f.notice, "updateNoticeOpenButton")
        compare(button.enabled, false)
        mouseClick(button)
        compare(f.controller.openCalls, 0)
        f.controller.busy = false
        tryCompare(button, "enabled", true)
        compare(f.controller.openCalls, 0)
    }

    function test_errorAppearsOnlyAfterFailedExplicitAction() {
        const f = fixture({available: true, errorCode: "background_check_failed", openResult: false})
        const error = findChild(f.notice, "updateNoticeError")
        const button = findChild(f.notice, "updateNoticeOpenButton")
        compare(error.visible, false)
        mouseClick(button)
        compare(f.controller.openCalls, 1)
        compare(error.visible, true)
        compare(error.textFormat, Text.PlainText)
        f.controller.openResult = true
        mouseClick(button)
        compare(f.controller.openCalls, 2)
        compare(error.visible, false)
    }

    function test_newOfferClearsPreviousOpenFailure() {
        const f = fixture({available: true, openResult: false})
        mouseClick(findChild(f.notice, "updateNoticeOpenButton"))
        const error = findChild(f.notice, "updateNoticeError")
        compare(error.visible, true)
        f.controller.version = "0.6.0"
        tryCompare(error, "visible", false)
        compare(f.controller.openCalls, 1)
    }

    function test_msiProgressAndExplicitAction() {
        const f = fixture({available: true, canInstallMsi: true})
        const primary = findChild(f.notice, "updateNoticePrimaryButton")
        const secondary = findChild(f.notice, "updateNoticeOpenButton")
        const status = findChild(f.notice, "updateNoticeInstallStatus")
        verify(primary.visible && secondary.visible)
        verify(!primary.highlighted && !secondary.highlighted)
        mouseClick(primary)
        compare(f.controller.primaryCalls, 1)
        f.controller.busy = true
        f.controller.updatePercent = 42
        f.controller.updateStatus = "downloading"
        tryVerify(() => status.visible && status.text.includes("42"))
        verify(!primary.enabled)
        f.controller.updateStatus = "checking"
        verify(status.visible)
        f.controller.updateStatus = "confirming"
        verify(status.visible)
        f.controller.busy = false
        f.controller.updateStatus = "cancelled"
        verify(status.visible)
        mouseClick(secondary)
        compare(f.controller.openCalls, 1)
    }

    function test_packageLinkAndDebCommand() {
        const f = fixture({available: true, directDownloadName: "devour_0.6.11-1_amd64.deb",
            installCommand: "sudo apt install ./devour_0.6.11-1_amd64.deb"})
        const primary = findChild(f.notice, "updateNoticePrimaryButton")
        const command = findChild(f.notice, "updateNoticeInstallCommand")
        const copy = findChild(f.notice, "updateNoticeCopyButton")
        compare(command.text, f.controller.installCommand)
        verify(primary.visible && command.visible && copy.visible)
        mouseClick(primary)
        compare(f.controller.primaryCalls, 1)
        f.controller.directDownloadName = "Devour-0.6.11-Android-arm64.apk"
        f.controller.installCommand = ""
        verify(primary.visible && !command.visible && !copy.visible)
        mouseClick(primary)
        compare(f.controller.primaryCalls, 2)
    }

    function test_compactNoticeIsOneRowWithOneAction() {
        const f = fixture({available: true, canInstallMsi: true})
        const button = findChild(f.notice, "updateNoticeCompactButton")
        const text = findChild(f.notice, "updateNoticeCompactText")
        compare(button.visible, false)
        f.notice.compact = true
        verify(waitForPolish(f.notice))
        verify(button.visible && text.visible)
        for (const name of ["updateNoticeTitle", "updateNoticeDescription", "updateNoticePrimaryButton",
                            "updateNoticeInstallStatus", "updateNoticeInstallCommand", "updateNoticeCopyButton",
                            "updateNoticeOpenButton", "updateNoticeError"])
            compare(findChild(f.notice, name).visible, false, name)
        compare(button.text, "Update")
        mouseClick(button)
        compare(f.controller.primaryCalls, 1)
        f.controller.busy = true
        f.controller.updatePercent = 42
        f.controller.updateStatus = "downloading"
        tryVerify(() => text.text.includes("42"))
        compare(button.enabled, false)
        f.controller.busy = false
        f.controller.updateStatus = "download_failed"
        compare(text.color, Theme.danger)
        compare(button.enabled, true)

        // Linux: the link here, the command to copy in Settings.
        f.controller.updateStatus = ""
        f.controller.canInstallMsi = false
        f.controller.directDownloadName = "devour_0.6.11-1_amd64.deb"
        f.controller.installCommand = "sudo apt install ./devour_0.6.11-1_amd64.deb"
        compare(button.text, "Download")
        verify(text.visible && !text.text.includes("apt"))
        mouseClick(button)
        compare(f.controller.primaryCalls, 2)
        f.controller.installCommand = ""
        compare(text.visible, false)

        // No package for this platform: only the page, and its failure.
        f.controller.directDownloadName = ""
        compare(button.text, "Open release page")
        f.controller.openResult = false
        mouseClick(button)
        compare(f.controller.openCalls, 1)
        verify(text.visible && text.text.includes("release page"))
        compare(text.color, Theme.danger)
    }

    function test_untrustedVersionIsPlainTextAtNarrowWidths_data() {
        return [{tag: "440px window", contentWidth: 408},
                {tag: "360px window", contentWidth: 328}]
    }

    function test_untrustedVersionIsPlainTextAtNarrowWidths(data) {
        const version = "<img src='https://invalid.example/image'>" + "9".repeat(100)
        const f = fixture({available: true, version: version})
        f.notice.width = data.contentWidth
        const title = findChild(f.notice, "updateNoticeTitle")
        const description = findChild(f.notice, "updateNoticeDescription")
        const button = findChild(f.notice, "updateNoticeOpenButton")
        tryVerify(function() { return title.width > 0 && button.width > 0 })
        compare(title.textFormat, Text.PlainText)
        verify(title.text.indexOf(version) >= 0)
        compare(description.textFormat, Text.PlainText)
        verify(title.width <= data.contentWidth)
        verify(title.contentWidth <= title.width + 1)
        verify(description.width <= data.contentWidth)
        verify(button.width <= data.contentWidth)
        verify(f.notice.implicitHeight > button.height)
        compare(f.controller.openCalls, 0)
    }

    function test_translatedLayouts_data() {
        return ["ru", "en", "de", "fr", "hi", "zh", "es"]
            .map(code => ({tag: code, code: code}))
    }

    function test_translatedLayouts(data) {
        if (!languageDriver) {
            skip("Translations require the isolated language test executable")
            return
        }
        languageDriver.resetFixture()
        const f = fixture({available: true, version: "0.5.0"})
        languageDriver.preferences.language = data.code
        compare(languageDriver.effectiveLanguage(), data.code)
        verify(languageDriver.settingsAreIsolated())

        const title = findChild(f.notice, "updateNoticeTitle")
        const description = findChild(f.notice, "updateNoticeDescription")
        const button = findChild(f.notice, "updateNoticeOpenButton")
        const error = findChild(f.notice, "updateNoticeError")
        const sources = ["Update %1 is available",
                         "Open the release page to download and install the update.",
                         "Open release page",
                         "Could not open the release page. Please try again."]
        const labels = [title, description, button, error]
        for (let index = 0; index < sources.length; ++index) {
            const expected = languageDriver.expectedTranslation(data.code, "UpdateNotice", sources[index])
            verify(expected.length > 0, "A compiled translation is required: " + sources[index])
            tryCompare(labels[index], "text", index === 0 ? expected.arg(f.controller.version) : expected)
        }

        for (const viewportWidth of [440, 360]) {
            f.notice.width = viewportWidth - 32
            // Translation and wrapping can schedule another layout pass after
            // the text changes. Wait for its geometry, not just an event turn.
            verify(waitForPolish(f.notice), "The translated notice layout must settle")
            for (const label of [title, description]) {
                compare(label.textFormat, Text.PlainText)
                tryVerify(function() { return label.contentWidth <= label.width + 1 }, 1000,
                          "Translated text must fit horizontally: " + label.text)
                tryVerify(function() { return label.contentHeight <= label.height + 1 }, 1000,
                          "Translated text must fit vertically: " + label.text)
                const point = label.mapToItem(testCase, 0, 0)
                verify(point.x >= 0 && point.x + label.width <= viewportWidth,
                       "The translated label must fit the viewport")
            }
            verify(!button.contentItem.truncated, "The translated action must remain readable")
            verify(button.contentItem.contentHeight <= button.contentItem.height + 1)
            const buttonPoint = button.mapToItem(testCase, 0, 0)
            verify(buttonPoint.x >= 0 && buttonPoint.x + button.width <= viewportWidth)
            verify(buttonPoint.y + button.height <= testCase.height)
            if (viewportWidth === 440 && languageDriver.screenshotsEnabled()) {
                wait(250)
                const filename = "update-notice-" + data.code + ".png"
                verify(languageDriver.saveScreenshot(testCase, filename), "Could not save " + filename)
            }
        }
        compare(f.controller.openCalls, 0)

        // Home gives the compact notice 384 px and two lines of text beside the button.
        f.notice.compact = true
        f.notice.width = 384
        const compactTitle = findChild(f.notice, "updateNoticeCompactTitle")
        const compactText = findChild(f.notice, "updateNoticeCompactText")
        const compactButton = findChild(f.notice, "updateNoticeCompactButton")
        const states = [
            ["", "", "", false],
            ["Update", "The VPN reconnects after the update.", "", true],
            ["Download", "The install command is in Settings → About.", "devour_0.6.11-1_amd64.deb", false]]
        for (const [label, caption, download, msi] of states) {
            f.controller.canInstallMsi = msi
            f.controller.directDownloadName = download
            f.controller.installCommand = download.length > 0 ? "sudo apt install " + download : ""
            if (label.length > 0) {
                compare(compactButton.text, languageDriver.expectedTranslation(data.code, "UpdateNotice", label))
                compare(compactText.text, languageDriver.expectedTranslation(data.code, "UpdateNotice", caption))
            }
            verify(waitForPolish(f.notice))
            verify(!compactTitle.truncated && !compactButton.contentItem.truncated, compactButton.text)
            verify(compactButton.mapToItem(f.notice, compactButton.width, 0).x <= f.notice.width)
            // Home has 79 px for the notice in its usual window: a taller one
            // would make the connection block smaller.
            verify(f.notice.implicitHeight <= 72, f.notice.implicitHeight + " px: " + compactTitle.text
                + " / " + compactText.text)
            // Other systems have wider fonts, or none for a script.
            if (Qt.platform.os === "windows") {
                verify(compactTitle.lineCount + (compactText.visible ? compactText.lineCount : 0) <= 3,
                    compactTitle.text + " / " + compactText.text)
            }
            if (msi && languageDriver.screenshotsEnabled()) {
                wait(250)
                verify(languageDriver.saveScreenshot(testCase, "update-notice-compact-" + data.code + ".png"))
            }
        }
    }
}
