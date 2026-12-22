import QtQuick
import QtQuick.Controls.Basic
import QtTest
import Devour

TestCase {
    id: testCase
    name: "ApplicationLanguages"
    width: 440
    height: 800
    visible: true

    // Explicitly registered only in the isolated language executable.
    readonly property var driver: languageTestDriver
    when: windowShown
    property bool useDesktopLayout: false
    property bool showRootSettings: false
    SystemPalette { id: desktopPalette }
    SystemPalette { id: disabledPalette; colorGroup: SystemPalette.Disabled }

    Rectangle { anchors.fill: parent; color: Theme.background }
    Rectangle {
        id: desktopChrome
        anchors.top: parent.top
        width: parent.width
        height: 44
        color: Theme.surface
        visible: testCase.useDesktopLayout
        z: 1
        Label {
            anchors.left: parent.left
            anchors.leftMargin: Theme.spacingMedium
            anchors.verticalCenter: parent.verticalCenter
            text: "Devour"
            color: Theme.textSecondary
            font.pixelSize: Theme.fontCaption
        }
    }
    BottomTabBar {
        id: desktopTabs
        anchors.bottom: parent.bottom
        width: parent.width
        visible: testCase.useDesktopLayout
        currentIndex: 1
    }

    readonly property var locales: [
        { code: "ru", label: "Русский" },
        { code: "en", label: "English" },
        { code: "de", label: "Deutsch" },
        { code: "fr", label: "Français" },
        { code: "hi", label: "हिन्दी" },
        { code: "zh", label: "简体中文" },
        { code: "es", label: "Español" }
    ]

    QtObject {
        id: fakeUpdate
        property string version: ""
        property bool busy: false
        property string notes: ""
        property string signatureExplanation: ""
        property string errorMessage: ""
        property real progress: 0
        property bool downloadAllowed: false
        property bool retryAllowed: false
        property bool installAllowed: false
        property string consentToken: ""
        signal changed()
    }

    QtObject {
        id: fakeController
        property var protectionController: null
        property var devicesController: null
        property var updateController: fakeUpdate
        property string clientLifecycleState: "unenrolled"
        property bool clientProfileReady: false
        property bool canDisconnect: false
        property bool clientLifecycleBusy: false
        property bool clientCanDeactivate: false
        property string diagnosticsState: "not_enabled"
    }

    Loader {
        id: pageLoader
        anchors.fill: parent
        anchors.topMargin: testCase.useDesktopLayout ? desktopChrome.height : 0
        anchors.bottomMargin: testCase.useDesktopLayout ? desktopTabs.height : 0
        visible: !testCase.showRootSettings
        active: testCase.driver !== null
        sourceComponent: Component {
            ApplicationSettingsPage {
                applicationController: fakeController
                // QuickTest creates the Basic theme before applicationAvailable.
                // Pass the production palette through the control explicitly,
                // as the existing full-shell screenshot harness does.
                palette.window: desktopPalette.window
                palette.windowText: desktopPalette.windowText
                palette.base: desktopPalette.base
                palette.alternateBase: desktopPalette.alternateBase
                palette.text: desktopPalette.text
                palette.placeholderText: desktopPalette.placeholderText
                palette.button: desktopPalette.button
                palette.buttonText: desktopPalette.buttonText
                palette.highlight: desktopPalette.highlight
                palette.highlightedText: desktopPalette.highlightedText
                palette.toolTipBase: "#111a28"
                palette.toolTipText: "#f3f7fc"
                palette.mid: desktopPalette.mid
                palette.dark: desktopPalette.dark
                palette.disabled.text: disabledPalette.text
                palette.disabled.buttonText: disabledPalette.buttonText
                palette.disabled.windowText: disabledPalette.windowText
                palette.disabled.button: disabledPalette.button
                palette.disabled.base: disabledPalette.base
                preferences: !testCase.driver ? null : testCase.useDesktopLayout
                    ? testCase.driver.layoutPreferences : testCase.driver.preferences
            }
        }
    }

    Loader {
        id: settingsLoader
        anchors.fill: parent
        anchors.topMargin: testCase.useDesktopLayout ? desktopChrome.height : 0
        anchors.bottomMargin: testCase.useDesktopLayout ? desktopTabs.height : 0
        active: testCase.driver !== null && testCase.useDesktopLayout
        visible: testCase.showRootSettings
        sourceComponent: Component {
            SettingsPage {
                applicationController: fakeController
                palette: pageLoader.item.palette
                routeSettings: RouteSettings {}
            }
        }
    }

    SignalSpy {
        id: preferenceChanges
        target: testCase.driver ? testCase.driver.preferences : null
        signalName: "changed"
    }

    function init() {
        failOnWarning(/(TypeError|ReferenceError|Unable to assign|Binding loop)/)
        useDesktopLayout = false
        showRootSettings = false
        fakeController.diagnosticsState = "not_enabled"
        driver.resetFixture()
        tryCompare(pageLoader, "status", Loader.Ready)
        verify(driver.settingsAreIsolated())
        const combo = languageCombo()
        combo.popup.close()
        tryCompare(combo, "currentIndex", 2)
        preferenceChanges.clear()
    }

    function cleanup() {
        languageCombo().popup.close()
    }

    function languageCombo() {
        const combo = findChild(pageLoader.item, "languageComboBox")
        verify(combo !== null)
        return combo
    }

    function verifyTranslatedPage(code) {
        const expectedTitle = driver.expectedTranslation(code, "ApplicationSettingsPage", "Application")
        verify(expectedTitle.length > 0, "The selected language must have a compiled title translation")
        tryCompare(pageLoader.item.header, "title", expectedTitle)
        const section = findChild(pageLoader.item, "languageSectionLabel")
        const expectedSection = driver.expectedTranslation(code, "ApplicationSettingsPage", "LANGUAGE")
        verify(expectedSection.length > 0)
        if (code !== "en") verify(expectedTitle !== "Application" || expectedSection !== "LANGUAGE")
        tryCompare(section, "text", expectedSection)
        compare(languageCombo().textAt(0),
                driver.expectedTranslation(code, "ApplicationSettingsPage", "System language"))
    }

    function checkBounds(item) {
        const point = item.mapToItem(testCase, 0, 0)
        verify(point.x >= -1 && point.y >= -1, "The control must start inside the 440x800 page")
        verify(point.x + item.width <= width + 1, "The control must fit the page width")
        verify(point.y + item.height <= height + 1, "The control must fit the page height")
    }

    function checkTextLayout(item) {
        if (!item || !item.visible) return
        if (typeof item.text === "string" && item.text.length > 0
                && typeof item.contentHeight === "number") {
            const point = item.mapToItem(testCase, 0, 0)
            verify(item.contentHeight <= item.height + 1,
                   "Text must fit vertically: " + item.text)
            verify(point.x >= -1 && point.x + item.width <= width + 1,
                   "Text must fit horizontally: " + item.text)
        }
        for (const child of item.children || []) checkTextLayout(child)
    }

    function saveScreenshot(name) {
        if (driver.screenshotsEnabled()) {
            wait(250)
            verify(driver.saveScreenshot(testCase, name), "Could not save " + name)
        }
    }

    function chooseWithKeyboard(index) {
        const combo = languageCombo()
        combo.forceActiveFocus()
        keyClick(Qt.Key_Space)
        tryCompare(combo.popup, "opened", true)
        keyClick(Qt.Key_Home)
        for (let step = 0; step < index; ++step) keyClick(Qt.Key_Down)
        keyClick(Qt.Key_Return)
        tryCompare(combo.popup, "visible", false)
        tryCompare(combo, "currentIndex", index)
    }

    function test_allLanguagesSwitchImmediatelyAndPersist_data() {
        return locales.map((locale, index) => ({ tag: locale.code, code: locale.code,
                                                 label: locale.label, index: index + 1 }))
    }

    function test_allLanguagesSwitchImmediatelyAndPersist(data) {
        const combo = languageCombo()
        compare(combo.count, 8)
        compare(combo.valueAt(data.index), data.code)
        compare(combo.textAt(data.index), data.label)
        chooseWithKeyboard(data.index)
        compare(driver.preferences.language, data.code)
        compare(driver.effectiveLanguage(), data.code)
        verifyTranslatedPage(data.code)
        checkBounds(combo)
        verify(combo.contentItem.contentHeight <= combo.contentItem.height + 1,
               "The selected language label must not be vertically clipped")
        compare(driver.storedLanguage(), data.code)

        driver.reloadPreferences()
        tryCompare(combo, "currentIndex", data.index)
        compare(driver.preferences.language, data.code)
        verifyTranslatedPage(data.code)
    }

    function test_popupMouseSelectionAndBounds() {
        const combo = languageCombo()
        mouseClick(combo)
        tryCompare(combo.popup, "opened", true)
        verify(combo.popup.height <= 320)
        checkBounds(combo.popup.contentItem)
        const list = combo.popup.contentItem
        list.positionViewAtIndex(7, ListView.Contain)
        tryVerify(function() { return list.itemAtIndex(7) !== null })
        const spanish = list.itemAtIndex(7)
        checkBounds(spanish)
        mouseClick(spanish)
        tryCompare(combo.popup, "visible", false)
        compare(driver.preferences.language, "es")
        verifyTranslatedPage("es")
    }

    function test_desktopLayoutsAndPopup_data() {
        return locales.map(locale => ({ tag: locale.code, code: locale.code }))
    }

    function test_desktopLayoutsAndPopup(data) {
        useDesktopLayout = true
        fakeController.diagnosticsState = "active"
        driver.preferences.language = data.code
        tryCompare(settingsLoader, "status", Loader.Ready)
        tryVerify(function() { return findChild(pageLoader.item, "launchAtSignInRow").visible })
        verify(findChild(pageLoader.item, "startInTrayRow").visible)
        verify(findChild(pageLoader.item, "startInTrayRow").enabled)
        verify(findChild(pageLoader.item, "diagnosticsLogToggle").visible)
        for (const source of ["Start the app every time you sign in",
                              "Turned off in Windows Startup apps.",
                              "Turned off in desktop autostart settings.",
                              "Could not change launch at sign-in."]) {
            verify(driver.expectedTranslation(data.code, "ApplicationSettingsPage", source).length > 0,
                   "A compiled translation is required: " + source)
        }
        verifyTranslatedPage(data.code)
        wait(0)
        checkTextLayout(pageLoader.item)
        const combo = languageCombo()
        checkBounds(combo)
        saveScreenshot("application-" + data.code + ".png")
        mouseClick(combo)
        tryCompare(combo.popup, "opened", true)
        verify(combo.popup.height <= 320)
        checkBounds(combo.popup.contentItem)
        checkTextLayout(combo.popup.contentItem)
        const firstOption = combo.popup.contentItem.itemAtIndex(0)
        verify(firstOption !== null)
        compare(firstOption.contentItem.color, Theme.textPrimary,
                "The unselected popup text must use the production dark-theme foreground")
        saveScreenshot("application-" + data.code + "-languages.png")
        combo.popup.close()

        showRootSettings = true
        const expected = driver.expectedTranslation(data.code, "SettingsPage", "Settings")
        verify(expected.length > 0)
        tryCompare(settingsLoader.item.header, "title", expected)
        const applicationRow = findChild(settingsLoader.item, "applicationSettingsRow")
        tryCompare(applicationRow, "text",
                   driver.expectedTranslation(data.code, "SettingsPage", "Application"))
        wait(0)
        checkTextLayout(settingsLoader.item)
        saveScreenshot("settings-" + data.code + ".png")
        showRootSettings = false
        verify(driver.settingsAreIsolated())
    }

    function test_switchBackToEnglishAndKeepComboBinding() {
        chooseWithKeyboard(1)
        verifyTranslatedPage("ru")
        chooseWithKeyboard(2)
        verifyTranslatedPage("en")
        driver.preferences.language = "hi"
        tryCompare(languageCombo(), "currentIndex", 5)
        verifyTranslatedPage("hi")
        driver.preferences.connectOnStart = true
        driver.preferences.diagnosticsEnabled = false
        driver.preferences.launchAtSignIn = true
        compare(driver.preferences.launchAtSignIn, false)
        verify(driver.settingsAreIsolated())
        compare(languageCombo().currentIndex, 5)
        verifyTranslatedPage("hi")
    }

    function test_systemOptionAndUnsupportedStoredLanguage() {
        chooseWithKeyboard(0)
        compare(driver.preferences.language, "")
        compare(driver.storedLanguage(), "")
        verifyTranslatedPage(driver.effectiveLanguage())
        driver.reloadPreferences()
        tryCompare(languageCombo(), "currentIndex", 0)
        verifyTranslatedPage(driver.effectiveLanguage())
        // The field names the language in use, not just "System language".
        const effectiveIndex = languageCombo().languageCodes.indexOf(driver.effectiveLanguage())
        verify(effectiveIndex > 0)
        compare(languageCombo().displayText, languageCombo().textAt(0)
                + " (" + languageCombo().textAt(effectiveIndex) + ")")

        driver.setStoredLanguage("unsupported-locale")
        compare(driver.preferences.language, "")
        tryCompare(languageCombo(), "currentIndex", 0)
        verifyTranslatedPage(driver.effectiveLanguage())
    }

    function test_invalidSelectionCannotReplaceLanguage() {
        driver.preferences.language = "de"
        preferenceChanges.clear()
        for (const invalid of ["DE", "de-DE", "../../other", "unsupported"]) {
            driver.preferences.language = invalid
            compare(driver.preferences.language, "de")
            compare(driver.storedLanguage(), "de")
        }
        compare(preferenceChanges.count, 0)
        verifyTranslatedPage("de")
    }

    function test_systemDisplayLanguageFallback_data() {
        return [
            { tag: "russian", preferred: ["ru-RU"], expected: "ru" },
            { tag: "english", preferred: ["en-US"], expected: "en" },
            { tag: "german", preferred: ["de-DE"], expected: "de" },
            { tag: "french", preferred: ["fr-CA"], expected: "fr" },
            { tag: "hindi", preferred: ["hi-IN"], expected: "hi" },
            { tag: "simplified_chinese", preferred: ["zh-Hans-CN"], expected: "zh" },
            { tag: "traditional_chinese", preferred: ["zh-Hant-TW"], expected: "zh" },
            { tag: "spanish", preferred: ["es-MX"], expected: "es" },
            { tag: "unsupported_primary", preferred: ["it-IT", "en-US"], expected: "ru" },
            { tag: "no_display_language", preferred: [], expected: "ru" }
        ]
    }

    function test_systemDisplayLanguageFallback(data) {
        compare(driver.systemLanguageFor(data.preferred), data.expected)
    }

    function test_resetRestoresSystemWithoutDesktopSideEffects() {
        driver.preferences.language = "fr"
        driver.preferences.connectOnStart = true
        driver.preferences.startInTray = true
        driver.preferences.reset()
        compare(driver.preferences.language, "")
        compare(driver.preferences.connectOnStart, false)
        compare(driver.preferences.startInTray, false)
        verify(driver.settingsAreIsolated())
        tryCompare(languageCombo(), "currentIndex", 0)
        verifyTranslatedPage(driver.effectiveLanguage())
        driver.reloadPreferences()
        compare(driver.preferences.language, "")
    }
}
