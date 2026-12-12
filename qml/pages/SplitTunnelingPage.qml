pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import Devour

// Site policies are local and available on every plan. Inverse domains are
// resolved by the service through tunnel DNS, never by this editor.
Page {
    id: page
    required property var applicationController
    property var splitTunnel: null
    readonly property bool available: Boolean(splitTunnel) && splitTunnel.available === true
    readonly property bool mutationPending: Boolean(splitTunnel) && splitTunnel.mutationPending === true
    readonly property bool connected: Boolean(applicationController) && applicationController.canDisconnect
    property bool editingInverse: false
    property string actionError: ""
    readonly property var inverseList: splitTunnel ? splitTunnel.inverseDraft : null
    // A controller can disappear during reload before the dependent
    // "available" binding has reevaluated.
    readonly property var visibleEntries: !available || !splitTunnel ? []
        : editingInverse ? (inverseList ? inverseList.entries : []) : splitTunnel.entries
    readonly property bool modeEnabled: available && Boolean(splitTunnel)
        && (editingInverse ? splitTunnel.inverseEnabled : splitTunnel.enabled)
    readonly property var unresolved: available && splitTunnel ? splitTunnel.unresolved : []
    readonly property bool editorEnabled: available && !mutationPending && (!editingInverse ||
        (Boolean(inverseList) && inverseList.editable && !inverseList.invalidStoredDraft))
    signal backRequested()

    onSplitTunnelChanged: editingInverse = Boolean(splitTunnel) && splitTunnel.inverseEnabled

    function errorText(code) {
        switch (code) {
        case "invalid": return editingInverse
            ? qsTr("Enter a domain, an IPv4 or IPv6 address, or a CIDR network. Domains include their subdomains.")
            : qsTr("Enter a site name (example.com), an IPv4 address or a network such as 192.168.0.0/16 or 64.0.0.0/2.")
        case "private": return qsTr("This range cannot bypass the VPN: loopback, link-local, multicast and reserved addresses stay with the system.")
        case "duplicate": return qsTr("This entry is already in the list.")
        case "limit": return qsTr("The list is full. Remove a site first.")
        case "conflict": return qsTr("Turn off the opposite site or application mode first.")
        case "storage": return qsTr("Could not save site settings. Try again.")
        case "corrupt": return qsTr("The saved VPN-only list cannot be read. Clear the list before enabling it.")
        case "capability": return qsTr("Update the VPN service to use VPN-only sites. This service cannot enforce this policy.")
        case "admission": return qsTr("The VPN service did not accept the site policy. Try again.")
        case "disconnect": return qsTr("Disconnect VPN before changing this mode.")
        default: return code.length > 0 ? qsTr("Could not change the site policy. Try again.") : ""
        }
    }
    function addFromField() {
        if (!editorEnabled || !splitTunnel || (editingInverse && !inverseList)) return
        actionError = editingInverse ? inverseList.addEntry(siteInput.text) : splitTunnel.addEntry(siteInput.text)
        if (actionError.length === 0) siteInput.text = ""
    }
    function removeEntry(index) {
        if (mutationPending || !splitTunnel || (editingInverse && !inverseList)) return
        if (editingInverse) actionError = inverseList.removeEntry(index)
        else { splitTunnel.removeEntry(index); actionError = "" }
    }
    function setModeEnabled(checked) {
        if (mutationPending || !splitTunnel) return
        actionError = editingInverse ? splitTunnel.requestInverseEnabled(checked)
            : splitTunnel.requestExclusionsEnabled(checked)
    }

    background: Rectangle { color: Theme.background }
    header: PageHeader {
        title: qsTr("Split tunneling")
        subtitle: qsTr("Choose which sites and applications use the VPN")
        onBackClicked: page.backRequested()
    }
    ScrollView {
        id: scroll
        objectName: "splitTunnelScroll"
        anchors.fill: parent
        clip: true
        contentWidth: availableWidth
        ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
        ColumnLayout {
            width: scroll.availableWidth
            spacing: Theme.spacingSmall
            Label {
                Layout.fillWidth: true
                Layout.margins: Theme.spacingLarge
                visible: !page.available
                text: qsTr("Split tunneling is not available on this platform yet.")
                color: Theme.textSecondary
                font.pixelSize: Theme.fontCaption
                wrapMode: Text.WordWrap
            }
            ColumnLayout {
                Layout.fillWidth: true
                visible: !Theme.mobilePlatform || page.available
                spacing: Theme.spacingSmall
            Label {
                Layout.leftMargin: Theme.spacingLarge
                Layout.topMargin: Theme.spacingMedium
                text: qsTr("MODE")
                color: Theme.textSecondary
                font.pixelSize: Theme.fontCaption
                font.bold: true
                font.letterSpacing: Theme.letterSpacingWide
            }
            AppRadioButton {
                id: exclusionChoice
                objectName: "splitTunnelExclusionChoice"
                Layout.fillWidth: true
                Layout.leftMargin: Theme.spacingLarge
                Layout.rightMargin: Theme.spacingLarge
                checked: !page.editingInverse
                enabled: page.available && !page.mutationPending
                text: qsTr("Listed sites bypass the VPN")
                onClicked: { page.editingInverse = false; page.actionError = "" }
            }
            AppRadioButton {
                id: inverseChoice
                objectName: "splitTunnelInverseChoice"
                Layout.fillWidth: true
                Layout.leftMargin: Theme.spacingLarge
                Layout.rightMargin: Theme.spacingLarge
                checked: page.editingInverse
                enabled: page.available && !page.mutationPending
                text: qsTr("Only listed sites go through the VPN")
                onClicked: { page.editingInverse = true; page.actionError = "" }
            }
            ToggleRow {
                id: modeToggle
                objectName: "splitTunnelToggle"
                Layout.fillWidth: true
                enabled: page.available && !page.mutationPending
                text: page.editingInverse ? qsTr("VPN-only sites") : qsTr("Sites bypass the VPN")
                description: page.editingInverse
                    ? qsTr("Listed domains, IPs, networks OR enabled VPN-only applications use the VPN. Everything else goes directly from this computer.")
                    : qsTr("Listed sites and networks open directly, with your own address. Everything else stays in the VPN.")
                checked: page.modeEnabled
                onClicked: {
                    page.setModeEnabled(modeToggle.checked)
                    modeToggle.checked = Qt.binding(function() {
                        return page.modeEnabled
                    })
                }
            }
            Label {
                objectName: "splitTunnelInverseNotice"
                Layout.fillWidth: true
                Layout.leftMargin: Theme.spacingLarge
                Layout.rightMargin: Theme.spacingLarge
                visible: page.editingInverse
                text: qsTr("Domains include subdomains. Their DNS requests use the tunnel. While the VPN is down or reconnecting, selected traffic is blocked; other traffic stays direct.")
                color: Theme.textSecondary
                font.pixelSize: Theme.fontCaption
                wrapMode: Text.WordWrap
            }
            Label {
                objectName: "splitTunnelPolicyError"
                Layout.fillWidth: true
                Layout.leftMargin: Theme.spacingLarge
                Layout.rightMargin: Theme.spacingLarge
                text: page.errorText(page.actionError.length > 0 ? page.actionError
                    : page.splitTunnel ? page.splitTunnel.policyError : "")
                visible: text.length > 0
                color: Theme.danger
                font.pixelSize: Theme.fontCaption
                wrapMode: Text.WordWrap
            }
            Label {
                objectName: "splitTunnelSecureDnsNotice"
                Layout.fillWidth: true
                Layout.leftMargin: Theme.spacingLarge
                Layout.rightMargin: Theme.spacingLarge
                visible: page.editingInverse
                text: qsTr("Domain rules require system DNS. Secure DNS or cached IPs can bypass name rules; use IP rules in those cases. Sites sharing a selected IP may also use the VPN.")
                color: Theme.textSecondary
                font.pixelSize: Theme.fontCaption
                wrapMode: Text.WordWrap
            }
            AppButton {
                objectName: "splitTunnelReleaseInverseButton"
                Layout.fillWidth: true
                Layout.leftMargin: Theme.spacingLarge
                Layout.rightMargin: Theme.spacingLarge
                visible: page.editingInverse && page.available
                    && page.splitTunnel?.inverseRecoveryNeeded === true
                enabled: !page.mutationPending
                text: qsTr("Turn off VPN-only mode")
                onClicked: page.actionError = page.splitTunnel.requestInverseEnabled(false)
            }
            Label {
                Layout.leftMargin: Theme.spacingLarge
                Layout.topMargin: Theme.spacingMedium
                text: qsTr("SITES AND NETWORKS")
                color: Theme.textSecondary
                font.pixelSize: Theme.fontCaption
                font.bold: true
                font.letterSpacing: Theme.letterSpacingWide
            }
            TextField {
                id: siteInput
                objectName: "splitTunnelSiteField"
                Layout.fillWidth: true
                Layout.leftMargin: Theme.spacingLarge
                Layout.rightMargin: Theme.spacingLarge
                enabled: page.editorEnabled
                maximumLength: 2049
                placeholderText: page.editingInverse ? "example.com, 8.8.8.8, 2001:db8::/32"
                    : qsTr("example.com, 1.2.3.4 or 10.0.0.0/8")
                Accessible.name: page.editingInverse ? qsTr("Site to use the VPN") : qsTr("Site to bypass the VPN")
                color: Theme.textPrimary
                placeholderTextColor: Theme.textSecondary
                selectionColor: Theme.primary
                selectedTextColor: Theme.background
                font.pixelSize: Theme.fontLabel
                leftPadding: Theme.spacingMedium
                rightPadding: Theme.spacingMedium
                onTextEdited: page.actionError = ""
                onAccepted: if (text.trim().length > 0) page.addFromField()
                background: Rectangle {
                    implicitHeight: Theme.controlHeight
                    radius: height / 2
                    color: Theme.surfaceElevated
                    border.width: 1
                    border.color: siteInput.activeFocus ? Theme.primary : Theme.outline
                }
            }
            AppButton {
                objectName: "splitTunnelAddButton"
                Layout.fillWidth: true
                Layout.leftMargin: Theme.spacingLarge
                Layout.rightMargin: Theme.spacingLarge
                text: qsTr("Add")
                enabled: page.editorEnabled && siteInput.text.trim().length > 0
                highlighted: enabled
                onClicked: page.addFromField()
            }
            AppButton {
                objectName: "splitTunnelLocalNetworksButton"
                Layout.leftMargin: Theme.spacingLarge - Theme.spacingSmall
                visible: !page.editingInverse
                flat: true
                enabled: page.available
                text: qsTr("+ Local networks (10.x, 172.16-31.x, 192.168.x)")
                font.pixelSize: Theme.fontCaption
                onClicked: {
                    for (const network of ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"])
                        page.splitTunnel.addEntry(network)
                    page.actionError = ""
                }
            }
            Label {
                objectName: "splitTunnelStatus"
                Layout.fillWidth: true
                Layout.leftMargin: Theme.spacingLarge
                Layout.rightMargin: Theme.spacingLarge
                text: {
                    if (!page.available || !page.splitTunnel) return ""
                    if (page.editingInverse) {
                        if (page.inverseList && page.inverseList.invalidStoredDraft) return page.errorText("corrupt")
                        return qsTr("VPN-only destinations: %1.").arg(page.visibleEntries.length)
                            + (page.visibleEntries.length === 0 ? " " +
                                (page.splitTunnel.applicationsEnabled && page.splitTunnel.applicationDraft?.mode === "include" &&
                                 page.splitTunnel.applicationDraft.entries.length > 0
                                    ? qsTr("Selected applications still use the VPN.")
                                    : qsTr("An empty VPN-only list sends all traffic directly.")) : "")
                    }
                    if (page.splitTunnel.resolving) return qsTr("Looking up addresses...")
                    if (page.visibleEntries.length === 0)
                        return qsTr("Add the sites or networks that should open directly, for example your bank, a local service or your home network.")
                    // Domains are bypassed from live DNS answers inside the agent, so the
                    // client-side address count is only the numeric ranges; count entries.
                    return qsTr("Addresses that bypass the VPN: %1.").arg(page.visibleEntries.length)
                }
                color: Theme.textSecondary
                font.pixelSize: Theme.fontCaption
                wrapMode: Text.WordWrap
            }
            Label {
                Layout.fillWidth: true
                Layout.leftMargin: Theme.spacingLarge
                Layout.rightMargin: Theme.spacingLarge
                visible: page.available && !page.editingInverse && page.unresolved.length > 0
                text: page.available ? qsTr("Not found: %1").arg(page.unresolved.join(", ")) : ""
                color: Theme.danger
                font.pixelSize: Theme.fontCaption
                wrapMode: Text.WordWrap
            }
            AppButton {
                objectName: "splitTunnelClearInverseButton"
                Layout.fillWidth: true
                Layout.leftMargin: Theme.spacingLarge
                Layout.rightMargin: Theme.spacingLarge
                visible: page.editingInverse && Boolean(page.inverseList) && page.inverseList.invalidStoredDraft
                enabled: page.available && !page.mutationPending && Boolean(page.inverseList)
                text: qsTr("Clear VPN-only list")
                onClicked: page.actionError = page.inverseList.clear()
            }
            Repeater {
                model: page.visibleEntries
                delegate: RowLayout {
                    id: siteRow
                    required property string modelData
                    required property int index
                    Layout.fillWidth: true
                    Layout.leftMargin: Theme.spacingLarge
                    Layout.rightMargin: Theme.spacingLarge
                    Label {
                        Layout.fillWidth: true
                        text: siteRow.modelData
                        textFormat: Text.PlainText
                        color: Theme.textPrimary
                        font.pixelSize: Theme.fontLabel
                        wrapMode: Text.WrapAnywhere
                    }
                    AppButton {
                        objectName: "splitTunnelRemove" + siteRow.index
                        text: "×"
                        flat: true
                        enabled: !page.mutationPending
                        Accessible.name: qsTr("Remove %1").arg(siteRow.modelData)
                        onClicked: page.removeEntry(siteRow.index)
                    }
                }
            }
            ApplicationSplitDraftPanel {
                objectName: "applicationSplitDraftPanel"
                Layout.fillWidth: true
                Layout.leftMargin: Theme.spacingLarge
                Layout.rightMargin: Theme.spacingLarge
                Layout.topMargin: Theme.spacingLarge
                draft: page.splitTunnel ? page.splitTunnel.applicationDraft : null
                controller: page.splitTunnel
                connected: page.connected
            }
            }
            Item { Layout.fillWidth: true; implicitHeight: Theme.spacingLarge }
        }
    }
}
