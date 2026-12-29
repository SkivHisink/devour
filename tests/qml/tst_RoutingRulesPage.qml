import QtQuick
import QtTest
import QtQuick.Controls.Basic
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
        property bool nativeTunnel: false
        property bool applyPending: false
        property var appliedRevision: 0
        property string error: ""
        property string preset: "all-vpn"
        property var rules: []
        property string finalAction: "proxy"
        property bool journalAvailable: true
        property bool journalEnabled: false
        property string journalState: "off"
        property string journalError: ""
        property var journal: []
        property string lastAction: ""
        property string lastImport: ""
        property var importedRules: []
        property string lastName: ""
        property string quickActionError: ""
        property bool journalActive: false
        function setJournalActive(active) { journalActive = active }
        function setJournalEnabled(value) { journalEnabled = value; journalState = value ? "recording" : "off" }
        function clearJournal() { lastAction = "clear"; journal = [] }
        // A new folder goes first, like the controller places it.
        function addTargetsToFolder(targets, folder, name, action) {
            lastAction = "folder:" + targets.join(",") + ":" + folder + ":" + name + ":" + action
            if (folder >= 0) return {error: "", added: targets.length, moved: 0, folder: folder}
            const next = rules.slice()
            next.unshift({action: action, name: name, text: targets.join(", "), matchers: targets.slice(),
                          count: targets.length, kinds: ["address"], network: "any", enabled: true})
            rules = next
            return {error: "", added: targets.length, moved: 0, folder: 0}
        }
        property string quickActionDestination: ""
        function applyJournalQuickAction(target, name, action, destination) {
            quickActionDestination = destination
            const result = quickActionError.length > 0 ? {error: quickActionError}
                : addTargetsToFolder([target], -1, name, action)
            lastAction = "quick:" + target + ":" + name + ":" + action
            return result
        }
        function renameRule(index, name) { lastAction = "rename:" + index + ":" + name; return "" }
        function removeMatcher(index, matcher) { lastAction = "removeMatcher:" + index + ":" + matcher; return "" }
        property int gatherableCount: 0
        property int gatherLeft: 0
        property var gatherNames: ({})
        function gatherSingleRules(names, apply) {
            const result = {error: "", gathered: gatherableCount, folders: gatherableCount > 0 ? 1 : 0, left: gatherLeft}
            if (apply) {
                lastAction = "gather"
                gatherNames = names
                gatherableCount = 0
                rules = [{action: "direct", name: names.direct, text: "a.example, 192.0.2.7", matchers: ["domain:a.example", "192.0.2.7"],
                          count: 2, kinds: ["site", "address"], network: "any", enabled: true}]
            }
            return result
        }
        function setEnabled(value) { enabled = value; return "" }
        function applyPreset(id) { preset = id; return "" }
        function moveRule(from, to) {
            lastAction = "move:" + from + ":" + to
            const next = rules.slice()
            next.splice(to, 0, next.splice(from, 1)[0])
            rules = next
            return ""
        }
        function removeRule(index) { lastAction = "remove:" + index; return "" }
        function setFinalAction(action) { finalAction = action; return "" }
        function updateRule(index, action, text, network) {
            lastAction = "update:" + index + ":" + action + ":" + text + ":" + network
            return ""
        }
        function addRule(action, text, network, name) {
            if (text.indexOf("bad") >= 0) return "invalid:bad"
            lastAction = "add:" + action + ":" + text + ":" + network
            lastName = name === undefined ? "<none>" : name
            rules = rules.concat([{action: action, name: name || "", text: text, matchers: [text], count: 1,
                                   kinds: ["site"], network: network, enabled: true}])
            return ""
        }
        function setRuleEnabled(index, value) {
            lastAction = "enabled:" + index + ":" + value
            const next = rules.slice()
            next[index] = Object.assign({}, next[index], {enabled: value})
            rules = next
            return ""
        }
        function importJson(text) {
            lastImport = text
            if (text.indexOf("full:files.example") >= 0)
                return {error: "compound", count: 0, skippedRules: 0, skippedValues: 0}
            if (importedRules.length > 0) rules = importedRules
            return {error: "", count: 3, skippedRules: 1, skippedValues: 0}
        }
        function exportJson() { return "{\"routing\":{\"rules\":[]}}" }
        function importFromFile(url) { return {error: "", count: 0, skippedRules: 0, skippedValues: 0} }
        function exportToFile(url) { return "" }
    }

    QtObject {
        id: fakeController
        property int nameRulesDnsState: 0
    }

    RoutingRulesPage {
        id: page
        anchors.fill: parent
        applicationController: fakeController
        routingRules: fakeRules
    }

    TextEdit { id: pasteBox; visible: false }
    function pasted() {
        pasteBox.text = ""
        pasteBox.paste()
        return pasteBox.text
    }

    Component {
        id: freshPage
        RoutingRulesPage {
            anchors.fill: parent
            applicationController: fakeController
            routingRules: fakeRules
        }
    }

    // The journal only takes pointer events during its own interaction tests.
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
    function popup(name) {
        const item = findChild(page, name)
        verify(item !== null, name)
        return item
    }
    function closePopups() {
        for (const name of ["routingRuleMenu", "routingRulesImportMenu", "routingRulesExportMenu",
                            "routingRuleDialog", "routingRulesImportDialog"]) {
            const item = findChild(page, name)
            if (item) item.close()
        }
        tryVerify(function() {
            for (const name of ["routingRuleMenu", "routingRuleDialog", "routingRulesImportDialog"])
                if (findChild(page, name).visible) return false
            return true
        })
    }
    function defaultRules() {
        return [
            {action: "direct", text: "geosite:category-ru, geoip:ru", kinds: ["list", "country"], network: "any", enabled: true},
            {action: "block", text: "ads.example.com", kinds: ["site"], network: "any", enabled: true}
        ]
    }

    function init() {
        failOnWarning(/(TypeError|ReferenceError|Unable to assign|Binding loop)/)
        fakeRules.lastAction = ""
        fakeRules.lastImport = ""
        fakeRules.importedRules = []
        fakeRules.nativeTunnel = false
        page.search = ""
        page.actionFilter = "all"
        page.kindFilter = "all"
        page.stateFilter = "all"
        page.filtersOpen = false
        page.notice = ""
        page.actionError = ""
        fakeRules.rules = defaultRules()
        // New delegates are placed on the next layout polish.
        tryVerify(function() {
            const first = findChild(page, "routingRuleRow0")
            const second = findChild(page, "routingRuleRow1")
            if (first === null || second === null) return false
            // Each card sits in its own slot: compare positions on the page.
            return second.mapToItem(page, 0, 0).y >= first.mapToItem(page, 0, 0).y + first.height
        })
        waitForRendering(page)
        // Park the pointer away from the rule buttons left by a previous test.
        mouseMove(testCase, testCase.width - 2, testCase.height - 2)
    }
    function cleanup() {
        closePopups()
    }

    function test_ruleTextUsesTheCardWidth() {
        const card = row(0)
        const text = part(0, "routingRuleText")
        verify(text.width >= card.width * 0.45,
            "the rule text is squeezed: " + text.width + " of " + card.width)
        compare(text.lineCount, 1)
    }

    function test_protocolNoticeMatchesPlatform() {
        const notice = findChild(page, "routingRulesProtocolNotice")
        const wireGuard = findChild(page, "routingRulesWireGuardNotice")
        const windows = Qt.platform.os === "windows"
        verify(notice.visible)
        for (const protocol of ["VLESS", "VMess", "Trojan", "Shadowsocks", "Hysteria 2"])
            verify(notice.text.indexOf(protocol) >= 0, notice.text)
        compare(notice.text.indexOf("WireGuard") >= 0, windows)
        compare(notice.text.indexOf("AmneziaWG") >= 0, windows)
        // The WireGuard details are folded until asked for.
        const more = findChild(page, "routingRulesWireGuardMore")
        compare(more.visible, windows)
        verify(!wireGuard.visible)
        if (windows) {
            mouseClick(more)
            verify(wireGuard.visible)
            mouseClick(more)
            verify(!wireGuard.visible)
        }
    }

    function test_ruleControlsAreOutlinedAndClearOfTheText() {
        const card = row(1)
        const text = rectIn(part(1, "routingRuleText"), card)
        const button = part(1, "routingRuleMenuButton")
        verify(!button.hovered)
        verify(button.background.border.width >= 1, "the rule menu button has no outline without hover")
        verify(!overlaps(text, rectIn(button, card)), "the menu button overlaps the rule text")
        verify(!overlaps(text, rectIn(part(1, "routingRuleEnabled"), card)), "the switch overlaps the rule text")
    }

    function test_hoverOverMenuButtonHighlightsIt() {
        const card = row(1)
        const button = part(1, "routingRuleMenuButton")
        // A string copy: a value-type read stays live and follows the hover.
        const restingBorder = String(button.background.border.color)
        mouseMove(button.contentItem, button.contentItem.width / 2, button.contentItem.height / 2)
        tryCompare(button, "hovered", true)
        // Let the hover colour animation finish before judging it.
        wait(Theme.durationFast * 3)
        verify(button.background.border.width >= 1, "no outline under the pointer")
        verify(!Qt.colorEqual(button.background.color, card.color), "hover is invisible on the card")
        verify(String(button.background.border.color) !== restingBorder, "outline does not react to hover")
        mouseMove(card, 4, 4)
        tryCompare(button, "hovered", false)
    }

    function test_phoneWidthKeepsControlsInsideTheCard() {
        testCase.width = 360
        try {
            // Let the narrower layout settle before clicking in it.
            waitForRendering(page)
            mouseClick(findChild(page, "routingRulesFiltersButton"))
            tryVerify(() => page.filtersOpen)
            waitForRendering(page)
            const card = row(1)
            for (const name of ["routingRuleEnabled", "routingRuleMenuButton", "routingRuleText"]) {
                const rect = rectIn(part(1, name), card)
                verify(rect.x >= 0 && rect.x + rect.width <= card.width + 0.5, name + " leaves the card")
            }
            verify(part(1, "routingRuleText").width >= card.width * 0.3)
            // The toolbar and filters stay on the screen.
            for (const name of ["routingRuleAdd", "routingRulesImport", "routingRulesExport", "routingRulesFiltersButton",
                                "routingRulesActionFilter", "routingRulesKindFilter", "routingRulesStateFilter"]) {
                const item = findChild(page, name)
                const rect = rectIn(item, page)
                verify(rect.x >= 0 && rect.x + rect.width <= page.width + 0.5, name + " leaves the page")
            }
        } finally {
            page.filtersOpen = false
            testCase.width = 636
        }
    }

    function test_rightClickOpensTheMenuOfThatRule() {
        const menu = popup("routingRuleMenu")
        const card = row(1)
        mouseClick(card, card.width / 2, card.height / 2, Qt.RightButton)
        tryVerify(() => menu.opened)
        const title = findChild(menu, "routingRuleMenuTitle").text
        verify(title.indexOf("2") >= 0 && title.indexOf("ads.example.com") >= 0, title)
        verify(findChild(menu, "routingRuleMenuUp").enabled)
        verify(findChild(menu, "routingRuleMenuTop").enabled)
        verify(!findChild(menu, "routingRuleMenuDown").enabled)
        mouseClick(findChild(menu, "routingRuleMenuUp"))
        tryVerify(() => !menu.visible)
        compare(fakeRules.lastAction, "move:1:0")

        // The move put the other rule here, in a card of its own.
        tryVerify(() => findChild(page, "routingRuleRow1") !== null
            && part(1, "routingRuleText").text.indexOf("geosite:category-ru") >= 0)
        waitForRendering(page)
        const moved = row(1)
        mouseClick(moved, moved.width / 2, moved.height / 2, Qt.RightButton)
        tryVerify(() => menu.opened)
        mouseClick(findChild(menu, "routingRuleMenuDelete"))
        tryVerify(() => !menu.visible)
        compare(fakeRules.lastAction, "remove:1")
    }

    function test_menuButtonAndLongPressOpenTheMenu() {
        const menu = popup("routingRuleMenu")
        mouseClick(part(0, "routingRuleMenuButton"))
        tryVerify(() => menu.opened)
        verify(!findChild(menu, "routingRuleMenuUp").enabled, "the first rule cannot move up")
        verify(findChild(menu, "routingRuleMenuBottom").enabled)
        mouseClick(findChild(menu, "routingRuleMenuBottom"))
        tryVerify(() => !menu.visible)
        compare(fakeRules.lastAction, "move:0:1")

        // Touch screens: a long press on the card.
        tryVerify(() => findChild(page, "routingRuleRow1") !== null
            && part(1, "routingRuleText").text.indexOf("geosite:category-ru") >= 0)
        waitForRendering(page)
        const card = row(1)
        mousePress(card, card.width / 2, card.height / 2)
        tryVerify(() => menu.opened, 3000)
        mouseRelease(card, card.width / 2, card.height / 2)
        verify(findChild(menu, "routingRuleMenuTitle").text.indexOf("geosite:category-ru") >= 0)
    }

    function test_editOpensADialogWithTheRule() {
        const menu = popup("routingRuleMenu")
        const dialog = popup("routingRuleDialog")
        mouseClick(part(0, "routingRuleMenuButton"))
        tryVerify(() => menu.opened)
        mouseClick(findChild(menu, "routingRuleMenuEdit"))
        tryVerify(() => dialog.opened)
        verify(dialog.title.indexOf("1") >= 0, dialog.title)
        const matchers = findChild(dialog, "routingRuleMatchers")
        compare(matchers.text, "geosite:category-ru, geoip:ru")
        compare(findChild(dialog, "routingRuleAction").currentIndex, 1)
        verify(findChild(dialog, "routingRuleScope").text.indexOf("TCP and UDP") >= 0)
        matchers.text = "example.org"
        mouseClick(findChild(dialog, "routingRuleSave"))
        tryVerify(() => !dialog.visible)
        compare(fakeRules.lastAction, "update:0:direct:example.org:any")
        verify(findChild(page, "routingRulesNotice").text.indexOf("1") >= 0)
    }

    function test_editorKeepsEveryMatcher_data() {
        return [
            {tag: "below-old-field-limit", count: 256, width: 246},
            {tag: "above-old-field-limit", count: 257, width: 246},
            {tag: "maximum-size-rule", count: 512, width: 252},
            {tag: "mixed-with-regexp", count: 512, width: 252, mixed: true}
        ]
    }

    function test_editorKeepsEveryMatcher(data) {
        const values = []
        for (let i = 0; i < data.count; ++i)
            values.push("keyword:" + String(i).padStart(data.width, "a"))
        if (data.mixed) {
            values[0] = "regexp:^node[0-9]{1,3}$"
            values[1] = "regexp:^foo bar, baz;qux$"
            values[data.count - 1] = "10.0.0.0/8"
        }
        const full = values.join(data.mixed ? "\n" : ", ")
        const rules = defaultRules()
        rules[0].text = full
        fakeRules.rules = rules
        page.openEditor(0)
        const dialog = popup("routingRuleDialog")
        tryVerify(() => dialog.opened)
        const input = findChild(dialog, "routingRuleMatchers")
        compare(input.text.length, full.length)
        compare(input.text, full)
        const expected = data.mixed ? full.replace("{1,3}", "{2,4}") : full
        if (data.mixed) input.text = expected
        mouseClick(findChild(dialog, "routingRuleSave"))
        tryVerify(() => !dialog.visible)
        compare(fakeRules.lastAction, "update:0:direct:" + expected + ":any")
    }

    function test_editorBlocksSavingAClippedButValidPrefix() {
        const dialog = popup("routingRuleDialog")
        const input = findChild(dialog, "routingRuleMatchers")
        const save = findChild(dialog, "routingRuleSave")
        const prefix = "geosite:category-ru"
        function clip() {
            if (input.text.length > prefix.length) input.text = input.text.slice(0, prefix.length)
        }
        input.text = ""
        input.textChanged.connect(clip)
        try {
            page.openEditor(0)
            tryVerify(() => dialog.opened)
            compare(input.text, prefix)
            verify(!save.enabled)
            verify(findChild(dialog, "routingRuleDialogError").visible)
            mouseClick(save)
            verify(dialog.visible)
            compare(fakeRules.lastAction, "")
        } finally {
            input.textChanged.disconnect(clip)
        }
        dialog.close()
        tryVerify(() => !dialog.visible)
        page.openEditor(0)
        tryVerify(() => dialog.opened)
        compare(input.text, fakeRules.rules[0].text)
        verify(save.enabled && !input.readOnly)
    }

    function test_addRuleKeepsTheDialogOpenOnAnError() {
        const dialog = popup("routingRuleDialog")
        mouseClick(findChild(page, "routingRuleAdd"))
        tryVerify(() => dialog.opened)
        const matchers = findChild(dialog, "routingRuleMatchers")
        compare(matchers.text, "")
        verify(!findChild(dialog, "routingRuleSave").enabled)
        matchers.text = "bad entry"
        mouseClick(findChild(dialog, "routingRuleSave"))
        verify(dialog.visible)
        verify(findChild(dialog, "routingRuleDialogError").text.indexOf("bad") >= 0)
        matchers.text = "example.net"
        mouseClick(findChild(dialog, "routingRuleSave"))
        tryVerify(() => !dialog.visible)
        compare(fakeRules.lastAction, "add:proxy:example.net:any")
    }

    function test_networkChoiceAndWireGuardLimits() {
        if (Qt.platform.os !== "windows") skip("TCP/UDP-only rules are applied on Windows only")
        const dialog = popup("routingRuleDialog")
        mouseClick(findChild(page, "routingRuleAdd"))
        tryVerify(() => dialog.opened)
        const network = findChild(dialog, "routingRuleNetwork")
        const hint = findChild(dialog, "routingRuleNetworkHint")
        verify(network.visible)
        verify(!hint.visible)
        findChild(dialog, "routingRuleAction").currentIndex = 1
        network.currentIndex = 1
        verify(hint.visible)
        verify(findChild(dialog, "routingRuleScope").text.indexOf("TCP only") >= 0)
        // Keep the transport selector for IP blocks and userspace rules.
        findChild(dialog, "routingRuleAction").currentIndex = 2
        verify(!hint.visible)
        findChild(dialog, "routingRuleMatchers").text = "quic.example.com"
        network.currentIndex = 2
        const scope = findChild(dialog, "routingRuleScope")
        verify(scope.text.includes("UDP only"))
        fakeRules.nativeTunnel = true
        verify(scope.text.includes("DNS name blocks apply to TCP and UDP"))
        fakeRules.nativeTunnel = false
        mouseClick(findChild(dialog, "routingRuleSave"))
        tryVerify(() => !dialog.visible)
        compare(fakeRules.lastAction, "add:block:quic.example.com:udp")

        // A TCP-only Direct rule while WireGuard is selected: the page says the VPN will not connect.
        const warning = findChild(page, "routingRulesNetworkWarning")
        verify(!warning.visible)
        const rules = defaultRules()
        rules.push({action: "direct", text: "10.0.0.0/8", kinds: ["address"], network: "tcp", enabled: true})
        fakeRules.rules = rules
        verify(!warning.visible, "Xray applies TCP-only Direct rules")
        fakeRules.nativeTunnel = true
        verify(warning.visible)
        verify(warning.text.indexOf("3") >= 0, warning.text)
        tryVerify(() => findChild(page, "routingRuleRow2") !== null)
        const badge = part(2, "routingRuleNetworkBadge")
        verify(badge.visible)
        compare(badge.text, "TCP only")
        verify(!part(0, "routingRuleNetworkBadge").visible)
    }

    function test_switchTurnsARuleOffWithoutDeletingIt() {
        const toggle = part(1, "routingRuleEnabled")
        verify(toggle.checked)
        mouseClick(toggle)
        compare(fakeRules.lastAction, "enabled:1:false")
        compare(fakeRules.rules.length, 2)
        tryVerify(() => findChild(page, "routingRuleRow1") !== null)
        verify(!part(1, "routingRuleEnabled").checked)
        verify(part(1, "routingRuleText").font.strikeout)
        // The menu turns it back on.
        const menu = popup("routingRuleMenu")
        mouseClick(part(1, "routingRuleMenuButton"))
        tryVerify(() => menu.opened)
        mouseClick(findChild(menu, "routingRuleMenuToggle"))
        tryVerify(() => !menu.visible)
        compare(fakeRules.lastAction, "enabled:1:true")
    }

    function test_searchAndFiltersKeepTheRealNumbers() {
        const list = findChild(page, "routingRulesList")
        page.actionFilter = "block"
        tryCompare(list, "count", 1)
        tryVerify(() => findChild(page, "routingRuleRow1") !== null && findChild(page, "routingRuleRow1").visible)
        compare(part(1, "routingRuleNumber").text, "2.")
        verify(findChild(page, "routingRulesCount").text.indexOf("1 of 2") >= 0)
        page.actionFilter = "all"
        page.kindFilter = "country"
        tryCompare(list, "count", 1)
        compare(page.shownRules[0].index, 0)
        page.kindFilter = "all"
        page.search = "ADS.example"
        tryCompare(list, "count", 1)
        compare(page.shownRules[0].index, 1)
        page.search = "nothing-like-this"
        tryCompare(list, "count", 0)
        tryVerify(function() {
            const empty = findChild(page, "routingRulesEmpty")
            return empty !== null && empty.visible && empty.height > 0
        })
        page.search = ""
        const rules = defaultRules()
        rules[0].enabled = false
        fakeRules.rules = rules
        page.stateFilter = "off"
        tryCompare(list, "count", 1)
        compare(page.shownRules[0].index, 0)
        page.stateFilter = "on"
        tryCompare(list, "count", 1)
        compare(page.shownRules[0].index, 1)
    }

    function test_searchKeepsFocusWhenResultsChange() {
        const search = findChild(page, "routingRulesSearch")
        verify(search !== null)
        mouseClick(search)
        tryCompare(search, "activeFocus", true)
        keyClick(Qt.Key_A)
        keyClick(Qt.Key_D)
        tryCompare(page, "search", "ad")
        compare(page.shownRules.length, 1)
        tryCompare(search, "activeFocus", true)
        keyClick(Qt.Key_S)
        tryCompare(page, "search", "ads")

        const clearButton = findChild(search, "clearSearchButton")
        verify(clearButton !== null && clearButton.visible)
        mouseClick(clearButton)
        tryCompare(page, "search", "")
        compare(page.shownRules.length, 2)
        tryCompare(search, "activeFocus", true)
    }

    function test_manyRulesScrollInsideTheList() {
        const list = findChild(page, "routingRulesList")
        const rules = []
        for (let i = 0; i < 50; ++i)
            rules.push({action: i % 3 === 0 ? "block" : "proxy", text: "site" + i + ".example", kinds: ["site"],
                        network: "any", enabled: true})
        fakeRules.rules = rules
        tryCompare(list, "count", 50)
        verify(!findChild(page, "routingRulesPager").visible, "one page of rules needs no pager")
        waitForRendering(page)
        verify(list.contentHeight > list.height * 2, "50 rules fit without scrolling?")
        const listRect = rectIn(list, page)
        verify(listRect.y + listRect.height <= page.height + 0.5, "the list grows past the page")
        // The controls below the list stay on the screen.
        const finalBox = findChild(page, "routingRulesFinal")
        verify(rectIn(finalBox, page).y + finalBox.height <= page.height + 0.5, "the final action left the screen")
        // Only the visible rules are created.
        verify(findChild(page, "routingRuleRow49") === null || !findChild(page, "routingRuleRow49").visible
            || list.contentY > 0)
        list.positionViewAtEnd()
        tryVerify(() => findChild(page, "routingRuleRow49") !== null)
        compare(part(49, "routingRuleNumber").text, "50.")
    }

    function manyRules(count) {
        const rules = []
        for (let i = 0; i < count; ++i)
            rules.push({action: i % 3 === 0 ? "block" : "proxy", text: "site" + i + ".example", kinds: ["site"],
                        network: "any", enabled: true})
        return rules
    }

    function test_rulesAreShownByPages() {
        const list = findChild(page, "routingRulesList")
        const pager = findChild(page, "routingRulesPager")
        const previous = findChild(pager, "routingRulesPreviousPage")
        const next = findChild(pager, "routingRulesNextPage")
        const choice = findChild(pager, "routingRulesPageChoice")
        const started = Date.now()
        fakeRules.rules = manyRules(1024)
        tryCompare(list, "count", 50)
        tryVerify(() => pager.visible && pager.height > 0)
        verify(Date.now() - started < 3000, "the largest list opened slowly")
        const bar = rectIn(pager, page)
        verify(bar.y + bar.height <= page.height + 0.5 && bar.x >= 0 && bar.x + bar.width <= page.width + 0.5,
            "the pager is off the screen")
        compare(choice.displayText, "1–50 of 1024")
        verify(!previous.enabled && next.enabled)
        verify(previous.background.border.width > 0 && next.background.border.width > 0)

        mouseClick(next)
        tryCompare(choice, "displayText", "51–100 of 1024")
        tryVerify(() => findChild(page, "routingRuleRow50") !== null)
        compare(part(50, "routingRuleNumber").text, "51.")
        const first = rectIn(findChild(page, "routingRuleRow50"), list)
        verify(first.y >= -0.5 && first.y < 20, "a new page does not start at its first rule: " + first.y)
        // Any page is one choice away, and the last one is short.
        choice.popup.open()
        tryVerify(() => choice.popup.opened)
        verify(choice.popup.contentItem.mapToItem(page, 0, choice.popup.height).y <= page.height + 0.5, "the page list opens off the screen")
        choice.popup.close()
        choice.activated(20)
        tryCompare(choice, "displayText", "1001–1024 of 1024")
        compare(list.count, 24)
        verify(previous.enabled && !next.enabled)
        // Real numbers and rules on every page.
        list.positionViewAtEnd()
        tryVerify(() => findChild(page, "routingRuleRow1023") !== null)
        compare(part(1023, "routingRuleNumber").text, "1024.")
        page.openRuleMenu(page, page.pageRules[23], 0, 0)
        const menu = findChild(page, "routingRuleMenu")
        tryVerify(() => menu.opened)
        // The rule takes the list along when it goes to another page.
        menu.move(0)
        compare(fakeRules.lastAction, "move:1023:0")
        compare(page.currentPage, 0)
        tryVerify(() => findChild(page, "routingRuleRow0") !== null
            && part(0, "routingRuleText").text.indexOf("site1023.example") >= 0)
        compare(page.shownRules[1023].rule.text, "site1022.example")
        menu.close()
        tryVerify(() => !menu.visible)

        // From the keyboard the page box goes on from the page on screen.
        page.goToPage(3)
        choice.forceActiveFocus()
        keyClick(Qt.Key_Down)
        tryCompare(choice, "displayText", "201–250 of 1024")

        // The search covers every page and starts from its first one.
        page.goToPage(5)
        page.search = "site10"
        compare(page.currentPage, 0)
        compare(page.shownRules.length, 35)
        tryVerify(() => !pager.visible)
        page.search = ""
        // Rules that go away do not leave an empty page behind.
        page.goToPage(20)
        fakeRules.rules = manyRules(60)
        tryCompare(choice, "displayText", "51–60 of 60")
        compare(list.count, 10)
        fakeRules.rules = manyRules(3)
        tryVerify(() => !pager.visible && list.count === 3)
    }

    // The rule itself is on screen after the move, not only the page it went to.
    function test_movedRuleIsOnScreenAcrossThePageBorder() {
        const list = findChild(page, "routingRulesList")
        const menu = findChild(page, "routingRuleMenu")
        const move = (position, to) => {
            page.openRuleMenu(page, page.pageRules[position], 0, 0)
            tryVerify(() => menu.opened)
            menu.move(to)
            menu.close()
            tryVerify(() => !menu.visible)
        }
        const seen = (index, text) => tryVerify(() => {
            const item = findChild(page, "routingRuleRow" + index)
            if (item === null || findChild(item, "routingRuleText").text.indexOf(text) < 0) return false
            const place = rectIn(item, list)
            return place.y > -item.height && place.y < list.height
        }, 3000, text + " is not on screen as rule " + (index + 1))
        fakeRules.rules = manyRules(120)
        tryCompare(list, "count", 50)
        move(49, 50)
        compare(page.currentPage, 1)
        seen(50, "site49.example")
        compare(part(50, "routingRuleNumber").text, "51.")
        compare(page.shownRules[49].rule.text, "site50.example")
        move(0, 49)
        compare(page.currentPage, 0)
        seen(49, "site49.example")

        // With a filter a page border is somewhere else in the full list.
        fakeRules.rules = manyRules(120)
        page.actionFilter = "proxy"
        try {
            compare(page.shownRules.length, 80)
            const last = page.pageRules[49]
            const after = page.shownRules[50]
            compare(last.index, 74)
            compare(after.index, 76)
            move(49, after.index)
            compare(page.currentPage, 1)
            seen(after.index, last.rule.text)
            compare(page.shownRules[50].rule.text, last.rule.text)
            compare(page.shownRules[49].rule.text, after.rule.text)
        } finally {
            page.actionFilter = "all"
        }
    }

    function test_importStartsFromTheFirstRule() {
        const list = findChild(page, "routingRulesList")
        const pager = findChild(page, "routingRulesPager")
        const choice = findChild(pager, "routingRulesPageChoice")
        const importRules = count => {
            fakeRules.importedRules = manyRules(count)
            verify(page.finishImport(fakeRules.importJson("{}")))
        }
        const atTop = count => {
            tryCompare(list, "count", Math.min(count, 50))
            compare(page.currentPage, 0)
            compare(page.wantedPage, 0)
            tryVerify(() => findChild(page, "routingRuleRow0") !== null)
            // The result of the import is written above the rules.
            tryVerify(() => Math.abs(list.contentY - list.originY) < 1, 3000, "the import is not shown from its start")
        }
        fakeRules.rules = manyRules(1024)
        tryVerify(() => pager.visible)
        page.goToPage(20)
        importRules(3)
        atTop(3)
        importRules(1024)
        atTop(1024)
        tryCompare(choice, "displayText", "1–50 of 1024")
        // The same number of rules is another set all the same.
        page.goToPage(20)
        list.positionViewAtEnd()
        importRules(1024)
        atTop(1024)
        // A refused import leaves the user where they are.
        page.goToPage(20)
        verify(!page.finishImport({error: "json", count: 0, skippedRules: 0, skippedValues: 0}))
        compare(page.currentPage, 20)
        page.act("")
        // Shorter and longer again without an import, as edits in another window do.
        fakeRules.rules = manyRules(3)
        fakeRules.rules = manyRules(1024)
        compare(page.currentPage, 0)
    }

    function test_newRuleShowsItsPage() {
        const dialog = popup("routingRuleDialog")
        const add = (name = "") => {
            mouseClick(findChild(page, "routingRuleAdd"))
            tryVerify(() => dialog.opened)
            findChild(dialog, "routingRuleMatchers").text = "example.net"
            findChild(dialog, "routingRuleNameInput").text = name
            mouseClick(findChild(dialog, "routingRuleSave"))
            tryVerify(() => !dialog.visible)
        }
        // The first rule of a new page, found by its own name and number.
        fakeRules.rules = manyRules(100)
        add("Newest rule")
        compare(page.currentPage, 2)
        tryVerify(() => findChild(page, "routingRuleRow100") !== null)
        compare(part(100, "routingRuleName").text, "Newest rule")
        compare(part(100, "routingRuleNumber").text, "101.")
        compare(page.pageRules.length, 1)
        fakeRules.rules = manyRules(91)
        add()
        compare(page.currentPage, 1)
        compare(page.shownRules[91].rule.text, "example.net")
        // The filter hides the last rule: stay where the user is.
        fakeRules.rules = manyRules(160)
        page.actionFilter = "block"
        try {
            compare(page.pageCount, 2)
            compare(page.currentPage, 0)
            add()
            compare(page.allRules.length, 161)
            compare(page.shownRules.length, 54)
            compare(page.currentPage, 0)
        } finally {
            page.actionFilter = "all"
        }
    }

    function test_singleRulesAreCollectedOnRequest() {
        const offer = () => findChild(page, "routingRulesGather")
        fakeRules.gatherableCount = 2
        fakeRules.rules = manyRules(6)
        tryVerify(() => offer() !== null)
        verify(!offer().visible, "two single rules are not worth an offer")
        fakeRules.gatherableCount = 64
        fakeRules.gatherLeft = 1
        fakeRules.rules = manyRules(65)
        tryVerify(() => offer().visible)
        const button = findChild(offer(), "routingRulesGatherButton")
        verify(button.background.border.width > 0)
        // The header is laid out after the offer appears. Until then the button
        // is outside the window or moves away from the click.
        let last = null
        tryVerify(() => {
            const corner = button.mapToItem(testCase, button.width, button.height)
            const settled = last !== null && corner.x === last.x && corner.y === last.y
                && corner.x <= testCase.width && corner.y <= testCase.height
            last = corner
            return settled
        }, 3000, "the button did not settle in the window")
        mouseClick(button)
        compare(fakeRules.lastAction, "gather")
        // The same folders the journal's own actions fill.
        compare(fakeRules.gatherNames.direct, journalPage.journalFolderName("direct"))
        compare(fakeRules.gatherNames.proxy, journalPage.journalFolderName("proxy"))
        compare(fakeRules.gatherNames.block, journalPage.journalFolderName("block"))
        compare(page.actionError, "")
        compare(page.notice, "Collected rules: 64, folders: 1. Left as they are: 1. Moving them could change where some traffic goes.")
        tryVerify(() => !offer().visible)
        fakeRules.gatherLeft = 0
        page.notice = ""
    }

    function test_freshPageOpensAtTheTop() {
        // A real window size and the owner's rule count; the header settles after creation.
        testCase.width = 440
        testCase.height = 700
        const opened = createTemporaryObject(freshPage, testCase)
        verify(opened !== null)
        try {
            const list = findChild(opened, "routingRulesList")
            tryVerify(() => findChild(opened, "routingRuleRow0") !== null)
            waitForRendering(opened)
            wait(300)
            tryVerify(() => Math.abs(list.contentY - list.originY) < 1, 3000, "the page opened scrolled down")
            const toggle = findChild(opened, "routingRulesToggle")
            verify(toggle.mapToItem(opened, 0, 0).y >= 0, "the switch is above the visible area")
        } finally {
            testCase.width = 636
            testCase.height = 900
        }
    }

    function test_browserDnsNoticeAppearsWithRulesEnabled() {
        const notice = findChild(page, "routingRulesBrowserDnsNotice")
        verify(notice !== null)
        try {
            verify(notice.visible)
            verify(notice.text.includes("can bypass name rules"))
            verify(notice.text.includes("system DNS"))
            fakeRules.enabled = false
            verify(!notice.visible)
        } finally {
            fakeRules.enabled = true
        }
    }

    function test_liveApplyShowsProgressThenApplied() {
        const state = findChild(page, "routingRulesApplyState")
        verify(state !== null)
        try {
            verify(!state.visible)
            fakeRules.applyPending = true
            compare(state.text, "Applying routing rules…")
            verify(state.visible)
            fakeRules.applyPending = false
            fakeRules.appliedRevision = 7
            compare(state.text, "Applied.")
            tryVerify(() => !state.visible, 5000, "the applied note stays forever")
            // An older service still asks for a reconnect instead.
            fakeRules.reconnectRequired = true
            fakeRules.applyPending = true
            verify(!state.visible)
        } finally {
            fakeRules.applyPending = false
            fakeRules.reconnectRequired = false
        }
    }

    function test_pausedNameRulesSayWhy() {
        const state = findChild(page, "routingRulesDnsState")
        verify(state !== null)
        try {
            verify(!state.visible)
            fakeController.nameRulesDnsState = 1
            verify(!state.visible, "healthy name rules need no note")
            fakeController.nameRulesDnsState = 2
            verify(state.visible)
            verify(state.text.indexOf("Name rules paused") === 0)
            fakeController.nameRulesDnsState = 3
            verify(state.text.indexOf("kill switch") > 0)
            fakeRules.enabled = false
            verify(!state.visible, "no note while the rules are off")
        } finally {
            fakeController.nameRulesDnsState = 0
            fakeRules.enabled = true
        }
    }

    function test_expandingKeepsTheTopInView() {
        if (Qt.platform.os !== "windows") skip("The WireGuard details exist on Windows only")
        const list = findChild(page, "routingRulesList")
        list.positionViewAtBeginning()
        waitForRendering(page)
        const more = findChild(page, "routingRulesWireGuardMore")
        const notice = findChild(page, "routingRulesWireGuardNotice")
        mouseClick(more)
        tryVerify(() => notice.visible)
        verify(notice.text.includes("Blocked names return NXDOMAIN"))
        verify(notice.text.includes("the VPN takes priority"))
        verify(notice.text.includes("IPv6 answers for Direct names use the VPN"))
        tryVerify(() => Math.abs(list.contentY - list.originY) < 1, 2000, "the page jumped away from the top")
        verify(rectIn(findChild(page, "routingRulesToggle"), page).y >= 0, "the switch scrolled out of view")
        mouseClick(more)
        tryVerify(() => !notice.visible)
        tryVerify(() => Math.abs(list.contentY - list.originY) < 1)
    }

    function test_journalIsReachableInASmallWindow() {
        testCase.width = 440
        testCase.height = 640
        const requested = []
        const handler = function() { requested.push(1) }
        page.journalRequested.connect(handler)
        try {
            waitForRendering(page)
            for (const name of ["routingRulesJournalRow", "routingRulesFinal", "routingRuleAdd"]) {
                const item = findChild(page, name)
                verify(item !== null && item.visible, name)
                const rect = rectIn(item, page)
                verify(rect.y >= 0 && rect.y + rect.height <= page.height + 0.5, name + " is off the screen: " + rect.y)
            }
            verify(findChild(page, "routingRulesList").height > 0, "the rule list has no room")
            mouseClick(findChild(page, "routingRulesJournalRow"))
            compare(requested.length, 1)
            const action = findChild(page.header, "pageActionButton")
            verify(action !== null && action.visible, "no journal button in the header")
            mouseClick(action)
            compare(requested.length, 2)
        } finally {
            page.journalRequested.disconnect(handler)
            testCase.width = 636
            testCase.height = 900
        }
    }

    function test_importAndExportAreInTheToolbar() {
        const importMenu = popup("routingRulesImportMenu")
        mouseClick(findChild(page, "routingRulesImport"))
        tryVerify(() => importMenu.opened)
        verify(findChild(importMenu, "routingRulesImportFile") !== null)
        const dialog = popup("routingRulesImportDialog")
        mouseClick(findChild(importMenu, "routingRulesImportPaste"))
        tryVerify(() => dialog.opened)
        const area = findChild(dialog, "routingRulesJson")
        verify(!findChild(dialog, "routingRulesImportApply").enabled)
        area.text = '[{"outboundTag":"direct","domain":["full:files.example"],"ip":["8.8.8.0/24"]}]'
        mouseClick(findChild(dialog, "routingRulesImportApply"))
        verify(dialog.opened)
        compare(dialog.importError, "Devour cannot apply rules that combine sites and IP addresses exactly. Nothing was imported.")
        area.text = "{\"routing\":{\"rules\":[]}}"
        mouseClick(findChild(dialog, "routingRulesImportApply"))
        tryVerify(() => !dialog.visible)
        compare(fakeRules.lastImport, "{\"routing\":{\"rules\":[]}}")
        const notice = findChild(page, "routingRulesNotice")
        verify(notice.visible)
        verify(notice.text.indexOf("3") >= 0 && notice.text.indexOf("1") >= 0, notice.text)

        const exportMenu = popup("routingRulesExportMenu")
        mouseClick(findChild(page, "routingRulesExport"))
        tryVerify(() => exportMenu.opened)
        verify(findChild(exportMenu, "routingRulesExportFile") !== null)
        mouseClick(findChild(exportMenu, "routingRulesExportCopy"))
        tryVerify(() => !exportMenu.visible)
        verify(notice.text.indexOf("clipboard") >= 0, notice.text)
    }

    function test_journalButtonsAreAlwaysOutlined() {
        for (const name of ["trafficJournalFilter_all", "trafficJournalFilter_proxy",
                            "trafficJournalFilter_direct", "trafficJournalFilter_block",
                            "trafficJournalPause", "trafficJournalClear"]) {
            const button = findChild(journalPage, name)
            verify(button !== null, name)
            verify(button.highlighted || button.background.border.width >= 1, name + " has no outline")
        }
        verify(findChild(journalPage, "trafficJournalFilter_all").highlighted)
    }

    function setJournal(enabled, state, error) {
        fakeRules.journalEnabled = enabled
        fakeRules.journalState = state
        fakeRules.journalError = error
    }

    function test_emptyJournalSaysWhy() {
        const empty = findChild(journalPage, "trafficJournalEmpty")
        const note = findChild(journalPage, "trafficJournalStateNote")
        verify(empty !== null && note !== null)
        // A child of a hidden page is never visible: show the page while its note is judged.
        journalPage.visible = true
        try {
            setJournal(false, "off", "")
            compare(journalPage.journalStatus, "off")
            verify(empty.text.indexOf("Turn the journal on") === 0, empty.text)
            setJournal(true, "not-connected", "")
            verify(empty.text.indexOf("Connect the VPN") === 0, empty.text)
            setJournal(true, "recording", "")
            verify(empty.text.indexOf("Recording") === 0, empty.text)
            verify(!note.visible)
            setJournal(true, "unavailable", "etw-access-denied")
            verify(empty.text.indexOf("could not start") > 0, empty.text)
            verify(note.visible)
            compare(note.text, "Reason: etw-access-denied")
            // An older service has no state: the switch and the poll error decide.
            setJournal(true, "", "")
            compare(journalPage.journalStatus, "recording")
            setJournal(true, "", "agent-unreachable")
            compare(journalPage.journalStatus, "not-connected")
        } finally {
            setJournal(false, "off", "")
            journalPage.visible = false
        }
    }

    function test_journalRowShowsAppEngineAndRuleForEveryProtocol() {
        const rows = [
            {time: "10:00:01", network: "TCP", destination: "93.184.216.34:443", domain: "example.com",
             target: "example.com", rule: "tunnel", outbound: "proxy", app: "firefox.exe", engine: "wireguard"},
            {time: "10:00:02", network: "UDP", destination: "192.168.1.10:53", domain: "",
             target: "192.168.1.10:53", rule: "split", outbound: "direct", app: "svchost.exe", engine: "amneziawg"},
            {time: "10:00:03", network: "TCP", destination: "1.1.1.1:443", domain: "",
             target: "1.1.1.1:443", rule: "u2", outbound: "block", app: "", engine: "xray"},
            {time: "10:00:04", network: "TCP", destination: "8.8.8.8:443", domain: "",
             target: "8.8.8.8:443", rule: "default", outbound: "proxy", app: "chrome.exe", engine: "hysteria2"}
        ]
        try {
            setJournal(true, "recording", "")
            fakeRules.journal = rows
            compare(journalPage.rows.length, 4)
            const first = journalPage.detailLine(rows[0])
            for (const part of ["10:00:01", "TCP", "firefox.exe", "93.184.216.34:443", "all traffic via VPN", "WireGuard"])
                verify(first.indexOf(part) >= 0, part + " missing in: " + first)
            verify(journalPage.detailLine(rows[1]).indexOf("split tunneling") >= 0)
            verify(journalPage.detailLine(rows[1]).indexOf("AmneziaWG") >= 0)
            verify(journalPage.detailLine(rows[2]).indexOf("rule 2") >= 0)
            verify(journalPage.detailLine(rows[3]).indexOf("no rule") >= 0)
            verify(journalPage.detailLine(rows[3]).indexOf("Hysteria2") >= 0)
            journalPage.search = "chrome"
            compare(journalPage.rows.length, 1)
            compare(journalPage.rows[0].engine, "hysteria2")
            journalPage.search = ""
            journalPage.filter = "direct"
            compare(journalPage.rows.length, 1)
            compare(journalPage.rows[0].app, "svchost.exe")
        } finally {
            journalPage.search = ""
            journalPage.filter = "all"
            fakeRules.journal = []
            setJournal(false, "off", "")
        }
    }

    function test_journalGroupsRepeatedConnections() {
        const same = {network: "TCP", destination: "87.250.250.242:443", domain: "music.example",
                      target: "music.example", rule: "u3", outbound: "direct", app: "Music.exe", engine: "wireguard"}
        const rows = []
        for (let sequence = 6; sequence >= 2; --sequence)
            rows.push(Object.assign({sequence: sequence, time: "10:00:0" + sequence}, same))
        rows.push({sequence: 1, time: "10:00:01", network: "UDP", destination: "1.1.1.1:53", domain: "",
                   target: "1.1.1.1:53", rule: "final", outbound: "proxy", app: "svchost.exe", engine: "wireguard"})
        try {
            setJournal(true, "recording", "")
            fakeRules.journal = rows
            verify(journalPage.groupRepeats, "repeats are grouped by default")
            compare(journalPage.rows.length, 2)
            compare(journalPage.rows[0].count, 5)
            compare(journalPage.rows[0].target, "music.example")
            verify(journalPage.detailLine(journalPage.rows[0]).indexOf("10:00:02–10:00:06") === 0,
                journalPage.detailLine(journalPage.rows[0]))
            compare(journalPage.rows[1].count, 1)
            journalPage.groupRepeats = false
            compare(journalPage.rows.length, 6)
            journalPage.groupRepeats = true
            journalPage.filter = "proxy"
            compare(journalPage.rows.length, 1)
            compare(journalPage.rows[0].target, "1.1.1.1:53")
        } finally {
            journalPage.filter = "all"
            journalPage.groupRepeats = true
            fakeRules.journal = []
            setJournal(false, "off", "")
        }
    }

    // Owner rule 30.11: only neighbours merge, the journal order is kept.
    // A, B, B, C, A -> A, 2×B, C, A (not 2×B, C, 2×A).
    function test_journalGroupsOnlyConsecutiveRepeats() {
        function conn(sequence, target, app, outbound) {
            return {sequence: sequence, time: "10:00:0" + sequence, network: "TCP", destination: target + ":443",
                    domain: target, target: target, rule: "tunnel", outbound: outbound, app: app, engine: "wireguard"}
        }
        const a = "api.ipify.org", b = "music.example", c = "jira.example"
        try {
            setJournal(true, "recording", "")
            fakeRules.journal = [conn(5, a, "curl.exe", "proxy"), conn(4, b, "Music.exe", "proxy"),
                                 conn(3, b, "Music.exe", "proxy"), conn(2, c, "chrome.exe", "direct"),
                                 conn(1, a, "curl.exe", "proxy")]
            const rows = journalPage.rows
            compare(rows.length, 4)
            compare(rows.map(row => row.target).join(","), [a, b, c, a].join(","))
            compare(rows.map(row => row.count).join(","), "1,2,1,1")
            compare(rows[0].sequence, 5)
            compare(rows[3].sequence, 1)
            verify(journalPage.detailLine(rows[1]).indexOf("10:00:03–10:00:04") === 0, journalPage.detailLine(rows[1]))
            verify(journalPage.detailLine(rows[0]).indexOf("–") < 0, journalPage.detailLine(rows[0]))
            // A row hidden by the filter still separates the runs around it.
            journalPage.filter = "proxy"
            compare(journalPage.rows.map(row => row.target).join(","), [a, b, a].join(","))
            compare(journalPage.rows.map(row => row.count).join(","), "1,2,1")
            journalPage.filter = "all"
            journalPage.search = "ipify"
            compare(journalPage.rows.length, 2)
        } finally {
            journalPage.search = ""
            journalPage.filter = "all"
            fakeRules.journal = []
            setJournal(false, "off", "")
        }
    }

    // A run may hold several apps reaching one address; a click
    // opens it to show each record with its own time and app.
    function test_journalRunOpensToShowEachRecordAndApp() {
        function conn(sequence, target, app) {
            return {sequence: sequence, time: "10:00:0" + sequence, network: "TCP", destination: "104.26.13.205:443",
                    domain: target, target: target, rule: "tunnel", outbound: "proxy", app: app, engine: "wireguard"}
        }
        try {
            journalPage.visible = true
            setJournal(true, "recording", "")
            fakeRules.journal = [conn(5, "api.ipify.org", "curl.exe"), conn(4, "api.ipify.org", "chrome.exe"),
                                 conn(3, "api.ipify.org", "curl.exe"), conn(2, "music.example", "Music.exe"),
                                 conn(1, "api.ipify.org", "")]
            compare(journalPage.rows.length, 3)
            compare(journalPage.rows.map(row => row.count).join(","), "3,1,1")
            const summary = journalPage.detailLine(journalPage.rows[0])
            verify(summary.indexOf("10:00:03–10:00:05") === 0 && summary.indexOf("curl.exe, chrome.exe") > 0, summary)

            tryVerify(() => findChild(journalPage, "trafficJournalRow2") !== null)
            const run = findChild(journalPage, "trafficJournalRow0")
            const members = findChild(run, "trafficJournalRowMembers")
            verify(findChild(run, "trafficJournalRowExpand").visible)
            verify(!findChild(findChild(journalPage, "trafficJournalRow1"), "trafficJournalRowExpand").visible)
            verify(!members.visible)

            mouseClick(run, 40, 10)
            tryVerify(() => members.visible)
            const lines = [0, 1, 2].map(index => findChild(run, "trafficJournalRowMember" + index).text)
            verify(lines[0].indexOf("10:00:05") === 0 && lines[0].indexOf("curl.exe") > 0, lines[0])
            verify(lines[1].indexOf("10:00:04") === 0 && lines[1].indexOf("chrome.exe") > 0, lines[1])
            verify(lines[2].indexOf("10:00:03") === 0 && lines[2].indexOf("curl.exe") > 0, lines[2])
            verify(lines.every(line => line.indexOf("104.26.13.205:443") > 0), lines.join(" / "))
            compare(findChild(run, "trafficJournalRowMember3"), null)
            // The menu of an opened run is about the record under the pointer.
            const older = conn(4, "api.ipify.org", "chrome.exe")
            older.destination = "104.26.14.205:443"
            fakeRules.journal = fakeRules.journal.map(row => row.sequence === 4 ? older : row)
            journalPage.shownJournal = fakeRules.journal.slice()
            const memberLine = index => findChild(findChild(journalPage, "trafficJournalRow0"), "trafficJournalRowMember" + index)
            tryVerify(() => memberLine(1) && memberLine(1).text.indexOf("104.26.14.205") > 0)
            const rowMenu = findChild(journalPage, "trafficJournalRowMenu")
            for (const [index, address] of [[1, "104.26.14.205"], [0, "104.26.13.205"]]) {
                const line = memberLine(index)
                mouseClick(line, 40, line.height / 2, Qt.RightButton)
                tryVerify(() => rowMenu.opened)
                compare(findChild(rowMenu, "trafficJournalAction_copyAddress").text, "Copy the address " + address)
                rowMenu.close()
                tryVerify(() => !rowMenu.visible)
            }
            // A single record does not open.
            mouseClick(findChild(journalPage, "trafficJournalRow1"), 40, 10)
            verify(!journalPage.isExpanded(journalPage.rows[1]))

            // A new record joining the run keeps it open.
            const newest = conn(6, "api.ipify.org", "firefox.exe")
            newest.destination = "104.26.12.205:443"
            fakeRules.journal = [newest].concat(fakeRules.journal)
            tryVerify(() => journalPage.rows[0].count === 4)
            verify(journalPage.isExpanded(journalPage.rows[0]))
            verify(journalPage.detailLine(journalPage.rows[0]).indexOf("firefox.exe, curl.exe +1") > 0,
                   journalPage.detailLine(journalPage.rows[0]))

            // Search finds a run by any of its apps.
            journalPage.search = "chrome"
            compare(journalPage.rows.length, 1)
            compare(journalPage.rows[0].count, 4)
            journalPage.search = "104.26.13.205"
            compare(journalPage.rows[0].count, 4)
            journalPage.search = ""

            // A second click closes it.
            mouseClick(findChild(journalPage, "trafficJournalRow0"), 40, 10)
            tryVerify(() => !journalPage.isExpanded(journalPage.rows[0]))
            const currentRun = findChild(journalPage, "trafficJournalRow0")
            findChild(journalPage, "trafficJournalGroup").forceActiveFocus()
            keyClick(Qt.Key_Tab)
            verify(currentRun.activeFocus)
            keyClick(Qt.Key_Return)
            verify(journalPage.isExpanded(journalPage.rows[0]))
            keyClick(Qt.Key_Enter)
            verify(!journalPage.isExpanded(journalPage.rows[0]))
            keyClick(Qt.Key_Space)
            verify(journalPage.isExpanded(journalPage.rows[0]))

            // Literal-address runs show the address on each expanded member too.
            const address = {target: newest.destination, destination: newest.destination, domain: ""}
            fakeRules.journal = [Object.assign(conn(8, "", "curl.exe"), address),
                                 Object.assign(conn(7, "", "chrome.exe"), address)]
            tryCompare(journalPage, "newJournalRows", 0)
            compare(journalPage.rows[0].target, address.target)
            const addressRun = findChild(journalPage, "trafficJournalRow0")
            mouseClick(addressRun, 40, 10)
            tryVerify(() => findChild(addressRun, "trafficJournalRowMember1") !== null)
            for (let index = 0; index < 2; ++index)
                verify(findChild(addressRun, "trafficJournalRowMember" + index).text.includes(address.destination))

            // A restarted service can reuse sequences after clearing the journal.
            fakeRules.journal = []
            compare(journalPage.rows.length, 0)
            fakeRules.journal = [conn(8, "other.example", "curl.exe"), conn(7, "other.example", "chrome.exe")]
            compare(journalPage.rows[0].count, 2)
            verify(!journalPage.isExpanded(journalPage.rows[0]))
        } finally {
            journalPage.search = ""
            journalPage.filter = "all"
            journalPage.expandedGroups = ({})
            fakeRules.journal = []
            setJournal(false, "off", "")
            journalPage.visible = false
        }
    }

    function test_hiddenJournalIsNotWatchedClosely() {
        // Another tab hides the page; recording goes on without it.
        verify(!fakeRules.journalActive)
        journalPage.visible = true
        verify(fakeRules.journalActive)
        journalPage.visible = false
        verify(!fakeRules.journalActive)
    }

    function journalRows(first, last) {
        const rows = []
        for (let sequence = last; sequence >= first; --sequence)
            rows.push({sequence: sequence, time: "10:00:00", network: "TCP", destination: "10.0.0." + sequence + ":443",
                       domain: "", target: "10.0.0." + sequence + ":443", rule: "final", outbound: "proxy",
                       app: "", engine: "xray"})
        return rows
    }

    function test_journalRowMenuOpensOnRightClickAndNamesTheTarget() {
        const rows = [
            {sequence: 2, time: "10:00:02", network: "UDP", destination: "172.30.159.255:137", domain: "",
             target: "172.30.159.255:137", rule: "final", outbound: "proxy", app: "svchost.exe", engine: "xray"},
            {sequence: 1, time: "10:00:01", network: "TCP", destination: "93.184.216.34:443", domain: "example.com",
             target: "example.com", rule: "final", outbound: "proxy", app: "firefox.exe", engine: "xray"}
        ]
        const menu = findChild(journalPage, "trafficJournalRowMenu")
        verify(menu !== null)
        try {
            journalPage.visible = true
            setJournal(true, "recording", "")
            fakeRules.journal = rows
            tryVerify(() => findChild(journalPage, "trafficJournalRow1") !== null)
            const address = findChild(journalPage, "trafficJournalRow0")

            // A left click does not open it.
            mouseClick(address, 40, address.height / 2)
            wait(50)
            verify(!menu.visible)

            mouseClick(address, 40, address.height / 2, Qt.RightButton)
            tryVerify(() => menu.opened)
            const target = findChild(menu, "trafficJournalMenuTarget")
            compare(target.text, "172.30.159.255")
            // The address can be marked with the mouse and copied by hand.
            mouseDoubleClickSequence(target, 4, target.height / 2)
            verify(target.selectedText.length > 0, "the address cannot be selected")
            verify(menu.opened, "selecting closed the menu")
            verify(!findChild(menu, "trafficJournalAction_copyAddress").visible)
            compare(findChild(menu, "trafficJournalAction_copy").text, "Copy the address")
            mouseClick(findChild(menu, "trafficJournalAction_copy"))
            tryVerify(() => !menu.visible)
            compare(pasted(), "172.30.159.255")
            compare(findChild(journalPage, "trafficJournalActionNotice").text, "Copied: 172.30.159.255")
            compare(fakeRules.lastAction, "")
            mouseClick(address, 40, address.height / 2, Qt.RightButton)
            tryVerify(() => menu.opened)
            verify(findChild(menu, "trafficJournalMenuScope").text.indexOf("any port, every app") >= 0)
            mouseClick(findChild(menu, "trafficJournalAction_block"))
            tryVerify(() => !menu.visible)
            // A quick action collects its rows in the folder of that action.
            compare(fakeRules.lastAction, "quick:172.30.159.255:137:From the journal: blocked:block")
            compare(journalPage.actionError, "added")
            const notice = findChild(journalPage, "trafficJournalActionNotice")
            verify(notice.visible)
            if (Qt.platform.os === "windows")
                compare(notice.text, "Added to “From the journal: blocked”. It takes effect immediately.")
            else
                verify(notice.text.indexOf("Hysteria 2 is unsupported") >= 0, notice.text)

            // Touch screens: a long press opens it too.
            const site = findChild(journalPage, "trafficJournalRow1")
            site.pressAndHold()
            tryVerify(() => menu.opened)
            compare(findChild(menu, "trafficJournalMenuTarget").text, "example.com")
            compare(findChild(menu, "trafficJournalAction_copy").text, "Copy the site name")
            const copyAddress = findChild(menu, "trafficJournalAction_copyAddress")
            verify(copyAddress.visible && copyAddress.height > 0)
            compare(copyAddress.text, "Copy the address 93.184.216.34")
            mouseClick(copyAddress)
            tryVerify(() => !menu.visible)
            compare(pasted(), "93.184.216.34")
            site.pressAndHold()
            tryVerify(() => menu.opened)
            compare(findChild(menu, "trafficJournalMenuScope").text, "Rule for this hostname: any port, every app")
            fakeRules.quickActionError = "limits"
            mouseClick(findChild(menu, "trafficJournalAction_proxy"))
            tryVerify(() => !menu.visible)
            compare(fakeRules.lastAction, "quick:example.com:From the journal: via VPN:proxy")
            compare(journalPage.actionError, "error")
            compare(notice.text, "Too many rules or entries. Remove some first.")
            compare(fakeRules.quickActionDestination, "93.184.216.34:443")
            fakeRules.enabled = false
            fakeRules.quickActionError = ""
            mouseClick(site, 40, site.height / 2, Qt.RightButton)
            tryVerify(() => menu.opened)
            mouseClick(findChild(menu, "trafficJournalAction_proxy"))
            tryVerify(() => !menu.visible)
            compare(notice.text, "Rule saved. It will take effect when you turn on routing rules.")
        } finally {
            menu.close()
            fakeRules.enabled = true
            journalPage.actionError = ""
            fakeRules.lastAction = ""
            fakeRules.quickActionError = ""
            fakeRules.journal = []
            setJournal(false, "off", "")
            journalPage.visible = false
        }
    }

    function folderRows() {
        return [
            {sequence: 3, time: "10:00:03", network: "TCP", destination: "192.0.2.7:443", domain: "",
             target: "192.0.2.7:443", rule: "u1", ruleName: "Games", outbound: "direct", app: "game.exe", engine: "xray"},
            {sequence: 2, time: "10:00:02", network: "UDP", destination: "192.0.2.8:3478", domain: "",
             target: "192.0.2.8:3478", rule: "final", outbound: "proxy", app: "game.exe", engine: "xray"},
            {sequence: 1, time: "10:00:01", network: "TCP", destination: "192.0.2.7:80", domain: "",
             target: "192.0.2.7:80", rule: "final", outbound: "proxy", app: "game.exe", engine: "xray"}
        ]
    }

    function test_journalSelectedRowsGoToANewFolder() {
        const dialog = findChild(journalPage, "trafficJournalFolderDialog")
        try {
            journalPage.visible = true
            journalPage.groupRepeats = false
            setJournal(true, "recording", "")
            fakeRules.journal = folderRows()
            tryVerify(() => findChild(journalPage, "trafficJournalRow2") !== null)
            const select = findChild(journalPage, "pageActionButton")
            verify(select.visible)
            mouseClick(select)
            tryVerify(() => journalPage.selecting && journalPage.viewPaused)
            verify(findChild(journalPage, "trafficJournalSelectionBar").visible)
            verify(!findChild(journalPage, "trafficJournalPause").visible)
            const add = findChild(journalPage, "trafficJournalAddSelected")
            verify(!add.enabled)

            // One address on two ports is one entry: both rows are marked.
            mouseClick(findChild(journalPage, "trafficJournalRow0"), 60, 10)
            tryCompare(journalPage, "selectedCount", 1)
            verify(findChild(journalPage, "trafficJournalRow2").selected)
            verify(findChild(findChild(journalPage, "trafficJournalRow2"), "trafficJournalRowCheck").visible)
            mouseClick(findChild(journalPage, "trafficJournalRow1"), 60, 10)
            tryCompare(journalPage, "selectedCount", 2)
            compare(add.text, "Add to folder (2)")

            mouseClick(add)
            tryVerify(() => dialog.opened)
            const save = findChild(dialog, "trafficJournalFolderSave")
            verify(!save.enabled, "a new folder needs a name")
            findChild(dialog, "trafficJournalFolderName").text = "Games"
            findChild(dialog, "trafficJournalFolderAction").currentIndex = 1
            verify(save.enabled)
            mouseClick(save)
            tryVerify(() => !dialog.visible)
            compare(fakeRules.lastAction, "folder:192.0.2.7,192.0.2.8:-1:Games:direct")
            verify(!journalPage.selecting && !journalPage.viewPaused)
            compare(findChild(journalPage, "trafficJournalActionNotice").visible, true)
            verify(findChild(journalPage, "trafficJournalActionNotice").text.indexOf("“Games”") >= 0)
        } finally {
            dialog.close()
            journalPage.stopSelecting()
            journalPage.groupRepeats = true
            journalPage.actionError = ""
            fakeRules.lastAction = ""
            fakeRules.journal = []
            setJournal(false, "off", "")
            journalPage.visible = false
        }
    }

    function test_journalRowJoinsAnExistingRuleAndNamesIt() {
        const menu = findChild(journalPage, "trafficJournalRowMenu")
        const dialog = findChild(journalPage, "trafficJournalFolderDialog")
        try {
            journalPage.visible = true
            journalPage.groupRepeats = false
            fakeRules.rules = [{action: "direct", name: "Games", text: "192.0.2.9", matchers: ["192.0.2.9"], count: 1,
                                kinds: ["address"], network: "any", enabled: true}].concat(defaultRules())
            setJournal(true, "recording", "")
            fakeRules.journal = folderRows()
            tryVerify(() => findChild(journalPage, "trafficJournalRow0") !== null)
            const first = findChild(journalPage, "trafficJournalRow0")
            // The journal names the rule that decided.
            verify(journalPage.detailLine(first.modelData).indexOf("rule “Games”") >= 0, journalPage.detailLine(first.modelData))
            // What the rules are now does not change what decided then.
            const rules = fakeRules.rules
            fakeRules.rules = [Object.assign({}, rules[0], {enabled: false}),
                               {action: "direct", name: "Calls", text: "calls.example", matchers: ["calls.example"], count: 1,
                                kinds: ["site"], network: "any", enabled: true}].concat(rules.slice(1))
            verify(journalPage.detailLine(findChild(journalPage, "trafficJournalRow0").modelData).indexOf("rule “Games”") >= 0)
            fakeRules.rules = rules
            // Not certain which rules decided: the number alone.
            const unnamed = Object.assign({}, first.modelData, {ruleName: ""})
            verify(journalPage.detailLine(unnamed).indexOf("rule 1") >= 0, journalPage.detailLine(unnamed))
            compare(journalPage.grouped([first.modelData, unnamed]).length, 2)
            compare(journalPage.grouped([unnamed, unnamed]).length, 1)

            mouseClick(first, 60, 10, Qt.RightButton)
            tryVerify(() => menu.opened)
            mouseClick(findChild(menu, "trafficJournalAction_folder"))
            tryVerify(() => dialog.opened)
            // The rows are view delegates: search the dialog's visual tree, and
            // take a row only once the opening view has stopped rebuilding them.
            let games = null
            tryVerify(() => {
                const found = findChild(dialog.contentItem, "trafficJournalFolder0")
                wait(50)
                games = found !== null && found === findChild(dialog.contentItem, "trafficJournalFolder0")
                    && found.width > 0 ? found : null
                return games !== null
            })
            verify(games.text.indexOf("Games") >= 0, games.text)
            mouseClick(games)
            compare(dialog.choice, 0)
            mouseClick(findChild(dialog, "trafficJournalFolderSave"))
            tryVerify(() => !dialog.visible)
            compare(fakeRules.lastAction, "folder:192.0.2.7:0::proxy")
        } finally {
            menu.close()
            dialog.close()
            journalPage.groupRepeats = true
            journalPage.actionError = ""
            fakeRules.lastAction = ""
            fakeRules.journal = []
            setJournal(false, "off", "")
            journalPage.visible = false
        }
    }

    function test_namedRuleShowsItsNameAndOpensItsEntries() {
        fakeRules.rules = [{action: "direct", name: "Games", text: "games.example, 192.0.2.1, 192.0.2.2",
                            matchers: ["domain:games.example", "192.0.2.1", "192.0.2.2"], count: 3,
                            kinds: ["site", "address"], network: "any", enabled: true}].concat(defaultRules())
        tryVerify(() => findChild(page, "routingRuleRow2") !== null)
        compare(part(0, "routingRuleName").text, "Games")
        verify(part(0, "routingRuleName").visible)
        verify(!part(1, "routingRuleName").visible)
        const entries = part(0, "routingRuleEntries")
        verify(entries.visible)
        compare(entries.text, "Entries: 3")
        verify(!part(1, "routingRuleEntries").visible, "a single entry needs no list")
        mouseClick(entries)
        tryVerify(() => part(0, "routingRuleEntryList").visible)
        verify(!part(0, "routingRuleText").visible)
        // Each entry gets its own line once the list is laid out.
        tryVerify(() => part(0, "routingRuleEntry2").y > part(0, "routingRuleEntry1").y + 10)
        const second = part(0, "routingRuleEntry1")
        mouseClick(findChild(second, "routingRuleEntryRemove"))
        compare(fakeRules.lastAction, "removeMatcher:0:192.0.2.1")
        // The search finds a rule by its name.
        page.search = "gam"
        tryVerify(() => page.shownRules.length === 1)
        page.search = ""
        // The search rebuilt the rows: find the button again.
        tryVerify(() => findChild(page, "routingRuleRow2") !== null)
        mouseClick(part(0, "routingRuleEntries"))
        tryVerify(() => !part(0, "routingRuleEntryList").visible)

        const menu = popup("routingRuleMenu")
        mouseClick(row(0), row(0).width / 2, row(0).height / 2, Qt.RightButton)
        tryVerify(() => menu.opened)
        verify(findChild(menu, "routingRuleMenuTitle").text.indexOf("Games") >= 0)
        mouseClick(findChild(menu, "routingRuleMenuRename"))
        const rename = popup("routingRuleRenameDialog")
        tryVerify(() => rename.opened)
        const field = findChild(rename, "routingRuleRenameField")
        compare(field.text, "Games")
        field.text = "Play"
        mouseClick(findChild(rename, "routingRuleRenameSave"))
        tryVerify(() => !rename.visible)
        compare(fakeRules.lastAction, "rename:0:Play")
    }

    // Rule folders and journal selection at the owner's window and phone widths.
    function test_optionalFolderScreenshots() {
        // Other QML runners load this file without the language driver.
        if (typeof languageTestDriver === "undefined" || !languageTestDriver.screenshotsEnabled())
            skip("Set DEVOUR_LANGUAGE_SCREENSHOT_DIR for isolated UI previews")
        const games = []
        for (let index = 1; index <= 40; ++index) games.push("203.0.113." + index)
        const dialog = findChild(journalPage, "trafficJournalFolderDialog")
        try {
            languageTestDriver.preferences.language = "ru"
            fakeRules.rules = [
                {action: "direct", name: "Игры", text: games.join(", "), matchers: games, count: games.length,
                 kinds: ["address"], network: "any", enabled: true},
                {action: "proxy", name: "Из журнала: через VPN", text: "domain:video.example, domain:cdn.example, 104.18.32.47",
                 matchers: ["domain:video.example", "domain:cdn.example", "104.18.32.47"], count: 3,
                 kinds: ["site", "address"], network: "any", enabled: true},
                {action: "block", name: "", text: "ads.example.com", matchers: ["ads.example.com"], count: 1,
                 kinds: ["site"], network: "any", enabled: true}
            ]
            for (const size of [[440, 800], [360, 800]]) {
                testCase.width = size[0]
                testCase.height = size[1]
                page.openRules = ({})
                const rulesView = findChild(page, "routingRulesList")
                rulesView.positionViewAtIndex(0, ListView.Beginning)
                wait(300)
                verify(languageTestDriver.saveScreenshot(testCase, "rules-folders-ru-" + size[0] + ".png"))
                mouseClick(part(0, "routingRuleEntries"))
                tryVerify(() => part(0, "routingRuleEntryList").visible)
                rulesView.positionViewAtIndex(0, ListView.Beginning)
                wait(300)
                verify(languageTestDriver.saveScreenshot(testCase, "rules-folder-open-ru-" + size[0] + ".png"))
            }

            page.visible = false
            journalPage.visible = true
            journalPage.groupRepeats = false
            setJournal(true, "recording", "")
            fakeRules.journal = folderRows().map(row => Object.assign(row, {ruleName: row.rule === "u1" ? "Игры" : ""}))
            for (const size of [[440, 800], [360, 800]]) {
                testCase.width = size[0]
                testCase.height = size[1]
                tryVerify(() => findChild(journalPage, "trafficJournalRow2") !== null)
                journalPage.startSelecting(null)
                mouseClick(findChild(journalPage, "trafficJournalRow0"), 60, 10)
                mouseClick(findChild(journalPage, "trafficJournalRow1"), 60, 10)
                wait(300)
                verify(languageTestDriver.saveScreenshot(testCase, "journal-select-ru-" + size[0] + ".png"))
                mouseClick(findChild(journalPage, "trafficJournalAddSelected"))
                tryVerify(() => dialog.opened)
                findChild(dialog, "trafficJournalFolderName").text = "Игры"
                wait(300)
                verify(languageTestDriver.saveScreenshot(testCase, "journal-folder-dialog-ru-" + size[0] + ".png"))
                dialog.close()
                tryVerify(() => !dialog.visible)
                journalPage.stopSelecting()
            }
        } finally {
            dialog.close()
            journalPage.stopSelecting()
            journalPage.groupRepeats = true
            fakeRules.journal = []
            setJournal(false, "off", "")
            journalPage.visible = false
            page.visible = true
            testCase.width = 636
            testCase.height = 900
            languageTestDriver.resetFixture()
        }
    }

    function test_optionalPagingScreenshots() {
        if (typeof languageTestDriver === "undefined" || !languageTestDriver.screenshotsEnabled())
            skip("Set DEVOUR_LANGUAGE_SCREENSHOT_DIR for isolated UI previews")
        const menu = findChild(journalPage, "trafficJournalRowMenu")
        try {
            languageTestDriver.preferences.language = "ru"
            const rules = [{action: "direct", name: "Из журнала: напрямую", text: "198.51.100.4, 198.51.100.188, 198.51.100.94",
                matchers: ["198.51.100.4", "198.51.100.188", "198.51.100.94"], count: 3, kinds: ["address"], network: "any", enabled: true}]
            for (let index = 1; index < 215; ++index)
                rules.push({action: "direct", name: "", text: "203.0." + (113 + index % 5) + "." + index, count: 1,
                    matchers: ["203.0.113." + index], kinds: ["address"], network: "any", enabled: true})
            fakeRules.gatherableCount = 214
            fakeRules.rules = rules
            const list = findChild(page, "routingRulesList")
            for (const size of [[636, 900], [360, 740]]) {
                testCase.width = size[0]
                testCase.height = size[1]
                page.goToPage(0)
                page.openAtTop()
                wait(300)
                verify(languageTestDriver.saveScreenshot(testCase, "rules-pages-top-ru-" + size[0] + ".png"))
                page.goToPage(1)
                wait(300)
                verify(languageTestDriver.saveScreenshot(testCase, "rules-pages-next-ru-" + size[0] + ".png"))
            }
            page.visible = false
            journalPage.visible = true
            setJournal(true, "recording", "")
            fakeRules.journal = folderRows()
            for (const size of [[636, 900], [360, 740]]) {
                testCase.width = size[0]
                testCase.height = size[1]
                tryVerify(() => findChild(journalPage, "trafficJournalRow1") !== null)
                const row = findChild(journalPage, "trafficJournalRow0")
                mouseClick(row, 60, row.height / 2, Qt.RightButton)
                tryVerify(() => menu.opened)
                findChild(menu, "trafficJournalMenuTarget").select(0, 6)
                wait(300)
                verify(languageTestDriver.saveScreenshot(testCase, "journal-menu-copy-ru-" + size[0] + ".png"))
                menu.close()
                tryVerify(() => !menu.visible)
            }
        } finally {
            menu.close()
            fakeRules.gatherableCount = 0
            fakeRules.rules = []
            fakeRules.journal = []
            setJournal(false, "off", "")
            journalPage.visible = false
            page.visible = true
            testCase.width = 636
            testCase.height = 900
            languageTestDriver.resetFixture()
        }
    }

    function test_newRuleDialogPassesTheName() {
        mouseClick(findChild(page, "routingRuleAdd"))
        const dialog = popup("routingRuleDialog")
        tryVerify(() => dialog.opened)
        findChild(dialog, "routingRuleNameInput").text = "Work"
        findChild(dialog, "routingRuleMatchers").text = "work.example"
        mouseClick(findChild(dialog, "routingRuleSave"))
        tryVerify(() => !dialog.visible)
        compare(fakeRules.lastAction, "add:proxy:work.example:any")
        compare(fakeRules.lastName, "Work")
    }

    function test_journalPauseKeepsRecordingAndFiltersPendingConnections() {
        const pause = findChild(journalPage, "trafficJournalPause")
        const list = findChild(journalPage, "trafficJournalList")
        const showNew = findChild(journalPage, "trafficJournalShowNew")
        try {
            journalPage.visible = true
            setJournal(true, "recording", "")
            verify(!pause.enabled)
            const old = journalRows(1, 60)
            old[0].app = "curl.exe"
            fakeRules.journal = old
            tryVerify(() => pause.enabled && list.contentHeight > list.height + 400)
            mouseClick(pause)
            verify(journalPage.viewPaused && pause.highlighted)
            verify(fakeRules.journalEnabled)
            compare(pause.text, "Resume view")
            const snapshot = journalPage.shownJournal
            const repeat = Object.assign({}, old[0], {sequence: 61, app: "chrome.exe"})
            const direct = Object.assign({}, journalRows(62, 62)[0], {outbound: "direct"})
            fakeRules.journal = [repeat].concat(old)
            compare(journalPage.newJournalRows, 1)
            fakeRules.journal = [direct, repeat].concat(old)
            verify(journalPage.shownJournal === snapshot)
            compare(journalPage.rows[0].sequence, 60)
            compare(pause.text, "Resume (2 new)")

            list.contentY = list.originY + 400
            verify(!list.atYBeginning && !showNew.visible)
            list.positionViewAtBeginning()
            tryVerify(() => list.atYBeginning)
            verify(!journalPage.followingJournal)
            journalPage.filter = "direct"
            compare(journalPage.rows.length, 0)
            compare(journalPage.newJournalRows, 1)
            journalPage.filter = "proxy"
            journalPage.search = "curl"
            compare(journalPage.rows.length, 1)
            // A new connection joins a matching run, but does not match by itself.
            compare(journalPage.newJournalRows, 1)
            journalPage.groupRepeats = false
            compare(journalPage.newJournalRows, 0)
            compare(pause.text, "Resume view")
            journalPage.groupRepeats = true
            pause.forceActiveFocus()
            keyClick(Qt.Key_Space)
            tryVerify(() => journalPage.followingJournal)
            compare(journalPage.search, "curl")
            compare(journalPage.filter, "proxy")
            compare(journalPage.rows.length, 1)
            compare(journalPage.rows[0].count, 2)
            compare(journalPage.rows[0].sequence, 61)
            compare(journalPage.newJournalRows, 0)
            compare(pause.text, "Pause view")
            journalPage.filter = "all"
            journalPage.search = ""
            compare(journalPage.rows[0].sequence, 62)
        } finally {
            journalPage.search = ""
            journalPage.filter = "all"
            journalPage.groupRepeats = true
            fakeRules.journal = []
            setJournal(false, "off", "")
            journalPage.visible = false
        }
    }

    function test_journalPauseCounterFitsNarrowView() {
        const pause = findChild(journalPage, "trafficJournalPause")
        const clear = findChild(journalPage, "trafficJournalClear")
        const originalWidth = testCase.width
        try {
            journalPage.visible = true
            setJournal(true, "recording", "")
            fakeRules.journal = journalRows(1, 1)
            tryVerify(() => pause.visible && pause.enabled)
            mouseClick(pause)
            fakeRules.journal = journalRows(1, 101)
            compare(pause.text, "Resume (100 new)")
            testCase.width = 260
            tryVerify(() => clear.y >= pause.y + pause.height)
            verify(pause.width >= pause.implicitWidth - 1)
            verify(pause.x + pause.width <= pause.parent.width + 1)
            verify(clear.x + clear.width <= clear.parent.width + 1)
            compare(journalPage.rows.length, 1)
        } finally {
            testCase.width = originalWidth
            fakeRules.journal = []
            setJournal(false, "off", "")
            journalPage.visible = false
        }
    }

    function test_journalPauseRespectsExpiryClearAndDisable() {
        const pause = findChild(journalPage, "trafficJournalPause")
        const clear = findChild(journalPage, "trafficJournalClear")
        try {
            journalPage.visible = true
            setJournal(true, "recording", "")
            fakeRules.journal = journalRows(1, 3)
            tryVerify(() => pause.enabled && pause.visible)
            mouseClick(pause)
            fakeRules.journal = journalRows(2, 4)
            compare(journalPage.rows.map(row => row.sequence).join(","), "3,2")
            compare(journalPage.newJournalRows, 1)
            fakeRules.journal = journalRows(4, 5)
            compare(journalPage.rows.length, 0)
            compare(journalPage.newJournalRows, 2)
            verify(journalPage.viewPaused)
            compare(journalPage.emptyText, "View paused. Recording continues.")

            mouseClick(clear)
            compare(fakeRules.lastAction, "clear")
            verify(!journalPage.viewPaused && !pause.enabled)
            compare(journalPage.newJournalRows, 0)
            fakeRules.journal = journalRows(6, 8)
            compare(journalPage.rows[0].sequence, 8)
            mouseClick(pause)
            verify(journalPage.viewPaused)
            setJournal(false, "off", "")
            verify(!journalPage.viewPaused && !pause.enabled)
            compare(journalPage.shownJournal.length, 0)
            compare(journalPage.newJournalRows, 0)

            fakeRules.journal = journalRows(1, 2)
            setJournal(true, "recording", "")
            mouseClick(pause)
            verify(journalPage.viewPaused)
            const menu = findChild(journalPage, "trafficJournalRowMenu")
            tryVerify(() => findChild(journalPage, "trafficJournalRow0") !== null)
            findChild(journalPage, "trafficJournalRow0").pressAndHold()
            tryVerify(() => menu.opened)
            fakeRules.journalAvailable = false
            tryVerify(() => !menu.visible)
            compare(menu.row, null)
            verify(!journalPage.viewPaused)
            compare(journalPage.shownJournal.length, 0)
        } finally {
            fakeRules.journal = []
            setJournal(false, "off", "")
            fakeRules.journalAvailable = true
            journalPage.visible = false
        }
    }

    function test_journalKeepsTheScrollPositionWhileNewRowsArrive() {
        const list = findChild(journalPage, "trafficJournalList")
        const showNew = findChild(journalPage, "trafficJournalShowNew")
        verify(list !== null && showNew !== null)
        try {
            journalPage.visible = true
            setJournal(true, "recording", "")
            const old = journalRows(1, 60)
            fakeRules.journal = old
            compare(journalPage.rows.length, 60)

            // A poll with the same rows does not rebuild the list.
            const shown = journalPage.shownJournal
            fakeRules.journal = old.slice()
            verify(journalPage.shownJournal === shown)

            tryVerify(() => list.contentHeight > list.height + 400)
            list.contentY = list.originY + 400
            verify(!list.atYBeginning)
            const firstVisible = list.indexAt(10, list.contentY + 5)
            fakeRules.journal = journalRows(61, 70).concat(old)
            compare(journalPage.rows.length, 60)
            compare(list.contentY, list.originY + 400)
            compare(list.indexAt(10, list.contentY + 5), firstVisible)
            compare(journalPage.newJournalRows, 10)
            verify(showNew.visible)
            verify(showNew.text.indexOf("10") >= 0, showNew.text)

            // The button brings the new rows in and returns to the top.
            mouseClick(showNew)
            compare(journalPage.rows.length, 70)
            tryVerify(() => list.atYBeginning)
            verify(!showNew.visible)
            compare(journalPage.rows[0].sequence, 70)

            // Search keeps a run if any member matches, including an older app.
            fakeRules.journal = fakeRules.journal.map(row => Object.assign({}, row, {app: "curl.exe"}))
            fakeRules.journal = [Object.assign({}, fakeRules.journal[0], {sequence: 71})]
                .concat(fakeRules.journal)
            journalPage.search = "curl"
            tryVerify(() => journalPage.rows.length === 70)
            list.contentY = list.originY + 400
            verify(!list.atYBeginning)
            const newMember = Object.assign({}, fakeRules.journal[0], {sequence: 72, app: "chrome.exe"})
            fakeRules.journal = [newMember].concat(fakeRules.journal)
            compare(journalPage.rows[0].count, 2)
            compare(journalPage.newJournalRows, 1)
            verify(showNew.visible)
            mouseClick(showNew)
            tryVerify(() => list.atYBeginning)
            compare(journalPage.rows[0].count, 3)
        } finally {
            journalPage.search = ""
            fakeRules.journal = []
            setJournal(false, "off", "")
            journalPage.visible = false
        }
    }

    function test_siteEntriesSayWhetherSubdomainsCount() {
        const matchers = ["domain:one.example", "full:two.example", "geosite:google", "192.0.2.1"]
        const rule = (name, list, separator) => ({action: "direct", name: name, text: list.join(separator), matchers: list,
            count: list.length, kinds: ["site"], network: "any", enabled: true})
        fakeRules.rules = [rule("", matchers.slice(0, 1), ", "), rule("Exact", matchers.slice(1, 2), ", "),
                           rule("Mixed", matchers, ", "), rule("", ["full:two.example", "regexp:^a, b$"], "\n")]
        tryVerify(() => findChild(page, "routingRuleRow3") !== null)
        compare(part(0, "routingRuleText").text, "one.example (with subdomains)")
        compare(part(1, "routingRuleText").text, "two.example (without subdomains)")
        compare(part(2, "routingRuleText").text,
            "one.example (with subdomains), two.example (without subdomains), geosite:google, 192.0.2.1")
        compare(part(3, "routingRuleText").text, "two.example (without subdomains)\nregexp:^a, b$")
        const menu = popup("routingRuleMenu")
        mouseClick(row(0), row(0).width / 2, row(0).height / 2, Qt.RightButton)
        tryVerify(() => menu.opened)
        verify(findChild(menu, "routingRuleMenuTitle").text.indexOf("one.example (with subdomains)") >= 0)
        menu.close()
        tryVerify(() => !menu.visible)
        // Removing an entry and editing the rule still use the stored form.
        mouseClick(part(2, "routingRuleEntries"))
        tryVerify(() => part(2, "routingRuleEntryList").visible)
        tryVerify(() => part(2, "routingRuleEntry2").y > part(2, "routingRuleEntry1").y + 10)
        const width = testCase.width
        try {
            testCase.width = 360
            waitForRendering(page)
            for (const index of [0, 1])
                verify(!part(2, "routingRuleEntry" + index).children[0].truncated, "the ending tells the two kinds apart")
        } finally {
            testCase.width = width
        }
        // The rows move back first: a button that moves under the press is no click.
        waitForRendering(page)
        mouseClick(findChild(part(2, "routingRuleEntry1"), "routingRuleEntryRemove"))
        compare(fakeRules.lastAction, "removeMatcher:2:full:two.example")
        page.openEditor(1)
        const dialog = popup("routingRuleDialog")
        tryVerify(() => dialog.opened)
        compare(findChild(dialog, "routingRuleMatchers").text, "full:two.example")
    }

    function test_subdomainSwitchDecidesWhatATypedSiteMeans() {
        const dialog = popup("routingRuleDialog")
        const input = findChild(dialog, "routingRuleMatchers")
        const subdomains = findChild(dialog, "routingRuleSubdomains")
        const save = findChild(dialog, "routingRuleSave")
        const add = (text, included) => {
            page.openEditor(-1)
            tryVerify(() => dialog.opened)
            wait(100)
            verify(subdomains.checked, "a new rule includes subdomains")
            input.text = text
            if (!included) mouseClick(subdomains)
            compare(subdomains.checked, included)
            compare(input.text, text)
            mouseClick(save)
            tryVerify(() => !dialog.visible)
            return fakeRules.lastAction
        }
        compare(add("one.example", true), "add:proxy:one.example:any")
        compare(add("one.example", false), "add:proxy:full:one.example:any")
        // A colon after the host is part of the address, not a prefix.
        compare(add("https://two.example/wiki/Help:Contents, three.example/a:b", false),
            "add:proxy:full:two.example, full:three.example:any")
        // Only plain names change; the separators stay.
        compare(add("a.example, https://b.example/path; 10.0.0.0/8 2001:db8::/32\n*.c.example,geosite:google,keyword:x,192.0.2.1\nregexp:^a, b$\nd.example", false),
            "add:proxy:full:a.example, full:b.example; 10.0.0.0/8 2001:db8::/32\n*.c.example,geosite:google,keyword:x,192.0.2.1\nregexp:^a, b$\nfull:d.example:any")

        const rule = list => ({action: "direct", name: "", text: list.join(", "), matchers: list, count: list.length,
            kinds: ["site"], network: "any", enabled: true})
        fakeRules.rules = [rule(["full:one.example", "192.0.2.1"]), rule(["domain:two.example"]),
                           rule(["domain:two.example", "full:three.example"]), rule(["geosite:google"])]
        for (const expected of [[0, false], [1, true], [2, true], [3, true]]) {
            page.openEditor(expected[0])
            compare(subdomains.checked, expected[1], "rule " + expected[0])
        }
        // Turning the switch changes the saved entries in plain sight.
        page.openEditor(0)
        tryVerify(() => dialog.opened)
        wait(100)
        mouseClick(subdomains)
        compare(input.text, "domain:one.example, 192.0.2.1")
        mouseClick(subdomains)
        compare(input.text, "full:one.example, 192.0.2.1")
        input.text += ", four.example"
        mouseClick(save)
        tryVerify(() => !dialog.visible)
        compare(fakeRules.lastAction, "update:0:direct:full:one.example, 192.0.2.1, full:four.example:any")
        // A mixed rule keeps each entry's own prefix.
        page.openEditor(2)
        tryVerify(() => dialog.opened)
        mouseClick(save)
        tryVerify(() => !dialog.visible)
        compare(fakeRules.lastAction, "update:2:direct:domain:two.example, full:three.example:any")
    }

    function test_editorButtonsStayOnASmallPhone() {
        const dialog = popup("routingRuleDialog")
        const size = [testCase.width, testCase.height]
        try {
            testCase.width = 360
            testCase.height = 640
            page.openEditor(-1)
            tryVerify(() => dialog.opened)
            wait(100)
            const save = findChild(dialog, "routingRuleSave")
            verify(save.mapToItem(null, 0, save.height).y <= testCase.height)
            verify(findChild(dialog, "routingRuleMatchers").height >= Theme.controlHeight)
        } finally {
            testCase.width = size[0]
            testCase.height = size[1]
        }
    }

    function test_wrappedFieldsNeverScrollSideways() {
        const flickable = area => {
            let item = area.parent
            while (item && item.contentWidth === undefined) item = item.parent
            return item
        }
        const width = testCase.width
        try {
            testCase.width = 360
            page.openEditor(-1)
            const dialog = popup("routingRuleDialog")
            tryVerify(() => dialog.opened)
            const input = findChild(dialog, "routingRuleMatchers")
            for (const text of ["example.com", "example.com, ".repeat(20), "a.example\n".repeat(20), ""]) {
                input.text = text
                waitForRendering(page)
                verify(flickable(input).contentWidth <= flickable(input).width, JSON.stringify(text))
                compare(flickable(input).parent.ScrollBar.horizontal.policy, ScrollBar.AlwaysOff)
            }
            dialog.close()
            tryVerify(() => !dialog.visible)
            const importing = popup("routingRulesImportDialog")
            importing.open()
            tryVerify(() => importing.opened)
            compare(flickable(findChild(importing, "routingRulesJson")).parent.ScrollBar.horizontal.policy, ScrollBar.AlwaysOff)
        } finally {
            testCase.width = width
        }
    }

    function test_noCountrySpecificSets() {
        // A general app: no ready-made sets tied to one country.
        for (const id of ["russia-direct", "blocked-only", "all-vpn"])
            verify(findChild(page, "routingPreset_" + id) === null, id + " is still offered")
        const example = findChild(popup("routingRuleDialog"), "routingRuleMatchers").placeholderText
        verify(example.indexOf(":ru") < 0 && example.indexOf("-ru") < 0 && example.indexOf(".ru") < 0, example)
    }
}
