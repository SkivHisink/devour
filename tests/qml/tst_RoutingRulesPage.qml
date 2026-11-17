import QtQuick
import QtTest
import Devour

TestCase {
    id: testCase
    name: "RoutingRulesPage"
    when: windowShown
    // The owner's desktop window width.
    width: 636
    height: 900
    visible: true

    Rectangle { anchors.fill: parent; color: Theme.background }

    QtObject {
        id: fakeRules
        property bool available: true
        property bool enabled: true
        property bool protocolSupported: true
        property bool reconnectRequired: false
        property string error: ""
        property string preset: "all-vpn"
        property var rules: []
        property string finalAction: "proxy"
        property bool journalAvailable: true
        property var journal: []
        property string lastAction: ""
        function setJournalActive(active) {}
        function clearJournal() { lastAction = "clear" }
        function addRuleForTarget(target, action) { return "" }
        function setEnabled(value) { enabled = value; return "" }
        function applyPreset(id) { preset = id; return "" }
        function moveRule(from, to) { lastAction = "move:" + from + ":" + to; return "" }
        function removeRule(index) { lastAction = "remove:" + index; return "" }
        function setFinalAction(action) { finalAction = action; return "" }
        function updateRule(index, action, text) { lastAction = "update:" + index; return "" }
        function addRule(action, text) { lastAction = "add"; return "" }
        function importJson(text) { return {error: "", count: 0, skippedRules: 0, skippedValues: 0} }
        function exportJson() { return "{}" }
    }

    QtObject { id: fakeController }

    RoutingRulesPage {
        id: page
        anchors.fill: parent
        applicationController: fakeController
        routingRules: fakeRules
    }

    // Hidden: inspected only, so it never takes the routing page's pointer events.
    TrafficJournalPage {
        id: journalPage
        anchors.fill: parent
        visible: false
        applicationController: fakeController
        routingRules: fakeRules
    }

    function row(index) {
        const item = findChild(page, "routingRuleRow" + index)
        verify(item !== null, "rule row " + index)
        return item
    }
    function part(index, name) {
        const item = findChild(row(index), name)
        verify(item !== null, name + " in rule " + index)
        return item
    }
    function rectIn(item, target) {
        const p = item.mapToItem(target, 0, 0)
        return Qt.rect(p.x, p.y, item.width, item.height)
    }
    function overlaps(a, b) {
        return a.x < b.x + b.width && b.x < a.x + a.width && a.y < b.y + b.height && b.y < a.y + a.height
    }

    function init() {
        failOnWarning(/(TypeError|ReferenceError|Unable to assign|Binding loop)/)
        fakeRules.lastAction = ""
        fakeRules.rules = [
            {action: "direct", text: "geosite:category-ru, geoip:ru"},
            {action: "block", text: "ads.example.com"}
        ]
        // New delegates are placed on the next layout polish.
        tryVerify(function() {
            const first = findChild(page, "routingRuleRow0")
            const second = findChild(page, "routingRuleRow1")
            return first !== null && second !== null && second.y >= first.y + first.height
        })
        waitForRendering(page)
        // Park the pointer away from the rule buttons left by a previous test.
        mouseMove(testCase, testCase.width - 2, testCase.height - 2)
    }

    function test_ruleTextUsesTheCardWidth() {
        const card = row(0)
        const text = part(0, "routingRuleText")
        verify(text.width >= card.width * 0.6,
            "the rule text is squeezed: " + text.width + " of " + card.width)
        compare(text.lineCount, 1)
    }

    function test_ruleButtonsAreAlwaysOutlinedAndClearOfTheText() {
        const card = row(1)
        const text = rectIn(part(1, "routingRuleText"), card)
        for (const name of ["routingRuleMoveUp", "routingRuleEdit", "routingRuleDelete"]) {
            const button = part(1, name)
            verify(!button.hovered)
            verify(button.background.border.width >= 1, name + " has no outline without hover")
            verify(!overlaps(text, rectIn(button, card)), name + " overlaps the rule text")
        }
    }

    function test_hoverOverButtonLabelHighlightsTheButton() {
        const card = row(1)
        for (const name of ["routingRuleMoveUp", "routingRuleEdit", "routingRuleDelete"]) {
            const button = part(1, name)
            // A string copy: a value-type read stays live and follows the hover.
            const restingBorder = String(button.background.border.color)
            // Over the label itself, where the owner pointed.
            mouseMove(button.contentItem, button.contentItem.width / 2, button.contentItem.height / 2)
            tryCompare(button, "hovered", true)
            // Let the hover colour animation finish before judging it.
            wait(Theme.durationFast * 3)
            verify(button.background.border.width >= 1, name + " has no outline under the pointer")
            verify(!Qt.colorEqual(button.background.color, card.color),
                name + " hover is invisible on the card")
            verify(String(button.background.border.color) !== restingBorder || button.danger,
                name + " outline does not react to hover")
            mouseMove(card, 4, 4)
            tryCompare(button, "hovered", false)
        }
    }

    function test_phoneWidthKeepsButtonsInsideTheCard() {
        testCase.width = 360
        try {
            waitForRendering(page)
            const card = row(1)
            const names = ["routingRuleMoveUp", "routingRuleEdit", "routingRuleDelete"]
            const rects = names.map(function(name) { return rectIn(part(1, name), card) })
            for (let i = 0; i < rects.length; ++i) {
                verify(rects[i].x >= 0 && rects[i].x + rects[i].width <= card.width,
                    names[i] + " leaves the card")
                verify(part(1, names[i]).width >= part(1, names[i]).contentItem.implicitWidth,
                    names[i] + " is narrower than its label")
                for (let j = i + 1; j < rects.length; ++j)
                    verify(!overlaps(rects[i], rects[j]), names[i] + " overlaps " + names[j])
            }
            verify(part(1, "routingRuleText").width >= card.width * 0.4)
        } finally {
            testCase.width = 636
        }
    }

    function test_journalButtonsAreAlwaysOutlined() {
        for (const name of ["trafficJournalFilter_all", "trafficJournalFilter_proxy",
                            "trafficJournalFilter_direct", "trafficJournalFilter_block",
                            "trafficJournalClear"]) {
            const button = findChild(journalPage, name)
            verify(button !== null, name)
            verify(button.highlighted || button.background.border.width >= 1, name + " has no outline")
        }
        verify(findChild(journalPage, "trafficJournalFilter_all").highlighted)
    }

    function test_noCountrySpecificSets() {
        // A general app: no ready-made sets tied to one country.
        for (const id of ["russia-direct", "blocked-only", "all-vpn"])
            verify(findChild(page, "routingPreset_" + id) === null, id + " is still offered")
        const example = findChild(page, "routingRuleMatchers").placeholderText
        verify(example.indexOf(":ru") < 0 && example.indexOf("-ru") < 0 && example.indexOf(".ru") < 0, example)
    }

    // Puts the config box near the bottom of a short window, with page left to scroll both ways.
    function showConfigBox() {
        testCase.height = 420
        waitForRendering(page)
        const view = findChild(page, "routingRulesScroll").contentItem
        const box = findChild(page, "routingRulesJsonScroll")
        const boxTop = box.mapToItem(view.contentItem, 0, 0).y
        view.contentY = Math.max(0, boxTop + box.height - view.height + 40)
        waitForRendering(page)
        verify(view.contentY > 0, "the page has nothing to scroll back")
        verify(view.contentY < view.contentHeight - view.height, "the page has nothing to scroll forward")
        return {view: view, box: box}
    }

    function test_wheelOverEmptyConfigBoxScrollsThePage() {
        try {
            const parts = showConfigBox()
            const area = findChild(page, "routingRulesJson")
            const start = parts.view.contentY
            // One notch down with the pointer on the box.
            mouseWheel(parts.box, parts.box.width / 2, 20, 0, -120)
            tryVerify(function() { return parts.view.contentY > start }, 2000, "the box ate the wheel (down)")
            const lower = parts.view.contentY
            mouseWheel(parts.box, parts.box.width / 2, 20, 0, 120)
            tryVerify(function() { return parts.view.contentY < lower }, 2000, "the box ate the wheel (up)")
            compare(area.text, "")
        } finally {
            testCase.height = 900
        }
    }

    function test_wheelOverLongConfigScrollsTheBoxFirst() {
        const area = findChild(page, "routingRulesJson")
        try {
            const lines = []
            for (let i = 0; i < 80; ++i) lines.push("{\"domain\": [\"line" + i + ".example\"]},")
            area.text = lines.join("\n")
            const parts = showConfigBox()
            const inner = parts.box.contentItem
            verify(inner.contentHeight > inner.height)
            const page0 = parts.view.contentY
            mouseWheel(parts.box, parts.box.width / 2, 20, 0, -120)
            tryVerify(function() { return inner.contentY > 0 }, 2000, "the long config did not scroll")
            compare(parts.view.contentY, page0)
            // At the box's end the page takes the wheel.
            inner.contentY = inner.contentHeight - inner.height
            mouseWheel(parts.box, parts.box.width / 2, 20, 0, -120)
            tryVerify(function() { return parts.view.contentY > page0 }, 2000, "the page did not take over at the box's end")
        } finally {
            area.text = ""
            testCase.height = 900
        }
    }

    function test_buttonsActOnTheirOwnRule() {
        verify(!part(0, "routingRuleMoveUp").enabled)
        mouseClick(part(1, "routingRuleMoveUp"))
        compare(fakeRules.lastAction, "move:1:0")
        mouseClick(part(1, "routingRuleDelete"))
        compare(fakeRules.lastAction, "remove:1")
        mouseClick(part(0, "routingRuleEdit"))
        compare(findChild(page, "routingRuleMatchers").text, "geosite:category-ru, geoip:ru")
    }
}
