import QtQuick
import QtQuick.Controls.Basic
import QtTest
import Devour

TestCase {
    id: testCase
    name: "PrivacyPage"
    when: windowShown
    visible: true
    width: 440
    height: 800

    readonly property var driver: typeof languageTestDriver !== "undefined" ? languageTestDriver : null

    Rectangle { anchors.fill: parent; color: Theme.background; z: -1 }

    Component { id: pageComponent; PrivacyPage { anchors.fill: testCase } }
    Component { id: noticeComponent; PrivacyNotice { anchors.fill: testCase } }
    SignalSpy { id: accepted; signalName: "accepted" }

    // Not in initTestCase: a skip there still runs the rows of data-driven tests.
    function init() {
        if (!driver) skip("Runs in devour_qml_language_tests")
    }

    function useLanguage(code) {
        failOnWarning(/(TypeError|ReferenceError|Unable to assign|Binding loop|Cannot open|textDocument)/)
        driver.resetFixture()
        driver.preferences.language = code
        compare(driver.effectiveLanguage(), code)
    }

    function languages() {
        return ["ru", "en", "de", "fr", "hi", "zh", "es"].map(code => ({ tag: code, code: code }))
    }

    function save(name) {
        if (driver.screenshotsEnabled()) verify(driver.saveScreenshot(testCase, name))
    }

    function test_policyIsBuiltIn_data() { return languages() }
    function test_policyIsBuiltIn(data) {
        useLanguage(data.code)
        const page = createTemporaryObject(pageComponent, testCase)
        const text = findChild(page, "privacyPolicyText")
        const russian = data.code === "ru"
        tryVerify(() => text.text.startsWith(russian ? "# Политика конфиденциальности Devour" : "# Devour Privacy Policy"),
                  5000, "The policy did not load")
        verify(text.text.includes(russian
            ? "**Мы не продаём, не используем и не раскрываем третьим лицам никакие данные ни для каких целей.**"
            : "**We do not sell, use or disclose to third parties any data for any purpose.**"))
        waitForRendering(page)
        // Rendered as Markdown over several screens, inside the page width.
        compare(text.textFormat, Text.MarkdownText)
        verify(text.contentHeight > testCase.height * 2)
        verify(text.contentWidth <= text.width)
        save("privacy-page-" + data.code + ".png")
    }

    function test_linksOpenAndAreReadable() {
        useLanguage("en")
        const page = createTemporaryObject(pageComponent, testCase)
        const text = findChild(page, "privacyPolicyText")
        waitForRendering(page)
        const links = []
        for (let y = 0; y < text.height; y += 8) {
            for (let x = 4; x < text.width; x += 40) {
                const link = text.linkAt(x, y)
                if (link && !links.some(known => known.link === link)) links.push({ link: link, x: x, y: y })
            }
        }
        compare(links.map(found => found.link).sort(), [
            "https://developers.cloudflare.com/1.1.1.1/privacy/public-dns-resolver/",
            "https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement",
            "https://policies.google.com/privacy"])
        let flick = text.parent
        while (flick.contentY === undefined) flick = flick.parent
        flick.contentY = links[0].y - 200
        waitForRendering(page)
        const at = text.mapToItem(page, links[0].x, links[0].y)
        const image = grabImage(page)
        let themed = 0
        for (let y = at.y - 12; y < at.y + 12; ++y) {
            for (let x = at.x; x < at.x + 40; ++x) {
                if (Qt.colorEqual(image.pixel(x, y), Theme.primary)) ++themed
            }
        }
        verify(themed > 10, "The link is not in the theme colour")
        save("privacy-links.png")
    }

    function test_noticeComesBeforeUse_data() { return languages() }
    function test_noticeComesBeforeUse(data) {
        useLanguage(data.code)
        const notice = createTemporaryObject(noticeComponent, testCase)
        accepted.target = notice
        accepted.clear()
        waitForRendering(notice)
        for (const source of ["We collect nothing", "Goes to your provider", "Goes to Cloudflare"]) {
            const expected = driver.expectedTranslation(data.code, "PrivacyNotice", source)
            verify(expected.length > 0)
            verify(contains(notice, expected), source)
        }
        const policy = findChild(notice, "privacyNoticePolicyButton")
        const accept = findChild(notice, "privacyNoticeAcceptButton")
        verify(policy.width <= testCase.width && accept.mapToItem(testCase, 0, accept.height).y <= testCase.height)
        save("privacy-notice-" + data.code + ".png")

        mouseClick(policy)
        tryCompare(notice, "depth", 2)
        tryCompare(notice, "busy", false)
        verify(findChild(notice.currentItem, "privacyPolicyText") !== null)
        compare(accepted.count, 0)
        notice.currentItem.backRequested()
        tryCompare(notice, "depth", 1)
        tryCompare(notice, "busy", false)
        mouseClick(accept)
        compare(accepted.count, 1)
    }

    function contains(item, text) {
        if (item.text === text) return true
        return Array.from(item.children || []).some(child => contains(child, text))
    }
}
