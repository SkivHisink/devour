pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import Devour

Page {
    id: page
    objectName: "modPanelPage"

    required property var mods
    required property string repository
    required property string modName
    signal backRequested()

    readonly property var panel: mods.panel?.repository === repository ? mods.panel : ({})
    readonly property bool ready: panel.status === "ready"
    readonly property int maximumValueLength: 4096
    readonly property int maximumMultilineLength: 16383
    property var descriptors: []
    property string layoutSignature: ""

    // A worker update carries a fresh QVariantMap, even when its layout is unchanged.
    // Keep the existing delegates, focus and pending input while updating their values.
    function updateLayout() {
        const source = page.panel.status === "ready" ? (page.panel.rows || []) : []
        const rows = []
        for (let index = 0; index < source.length; ++index) {
            const row = source[index]
            rows.push({ id: row.id, kind: row.kind, label: row.label })
        }
        const signature = JSON.stringify(rows)
        if (signature !== layoutSignature) {
            layoutSignature = signature
            descriptors = rows
        }
    }

    onPanelChanged: updateLayout()
    Component.onCompleted: updateLayout()

    function commitEdits() {
        for (let index = 0; index < controls.count; ++index) {
            if (controls.itemAt(index)?.invalidEdit)
                return false
        }
        for (let index = 0; index < controls.count; ++index)
            controls.itemAt(index)?.commit()
        return true
    }

    background: Rectangle { color: Theme.background }
    header: PageHeader {
        title: page.panel.title || page.modName
        onBackClicked: page.backRequested()
    }

    ScrollView {
        id: scroll
        anchors.fill: parent
        clip: true
        contentWidth: availableWidth

        ColumnLayout {
            width: scroll.availableWidth
            spacing: Theme.spacingSmall

            Label {
                Layout.fillWidth: true
                Layout.leftMargin: Theme.spacingLarge
                Layout.rightMargin: Theme.spacingLarge
                Layout.topMargin: Theme.spacingMedium
                visible: !page.ready
                color: page.panel.status === "error" ? Theme.danger : Theme.textSecondary
                font.pixelSize: Theme.fontLabel
                textFormat: Text.PlainText
                wrapMode: Text.WordWrap
                text: {
                    if (page.panel.status !== "error")
                        return qsTr("Opening mod…")
                    switch (page.panel.message) {
                    case "integrity": return qsTr("The mod application failed its integrity check.")
                    case "launch_privileged": return qsTr("Open this mod from a standard user session.")
                    case "timeout": return qsTr("The mod did not respond. Open it again to retry.")
                    case "protocol": return qsTr("This mod sent an invalid panel.")
                    case "exited": return qsTr("The mod stopped. Open it again to restart.")
                    default: return qsTr("The mod panel could not be opened.")
                    }
                }
            }

            Repeater {
                id: controls
                model: page.descriptors

                delegate: ColumnLayout {
                    id: row
                    required property var modelData
                    readonly property var rowState: page.panel.state?.[modelData.id]
                    readonly property string remoteValue: rowState?.value ?? ""
                    readonly property bool interactive: !!rowState && rowState.enabled !== false && visible
                    readonly property bool invalidEdit: visible && control.item?.invalidEdit === true
                    readonly property int valueLimit: modelData.kind === "multiline"
                        ? page.maximumMultilineLength : page.maximumValueLength
                    objectName: "modPanelRow-" + modelData.id
                    visible: rowState?.visible !== false
                    Layout.fillWidth: true
                    Layout.leftMargin: Theme.spacingLarge
                    Layout.rightMargin: Theme.spacingLarge
                    Layout.bottomMargin: Theme.spacingTiny
                    spacing: Theme.spacingTiny

                    function commit() {
                        if (control.item && typeof control.item.commit === "function")
                            control.item.commit()
                    }

                    function dispatch(value) {
                        if (interactive && page.ready
                                && (typeof value !== "string" || value.length <= valueLimit))
                            page.mods.panelEvent(page.repository, modelData.id, value)
                    }

                    Label {
                        Layout.fillWidth: true
                        visible: row.modelData.kind !== "action" && text.length > 0
                        text: row.modelData.label
                        textFormat: Text.PlainText
                        color: Theme.textSecondary
                        font.pixelSize: Theme.fontCaption
                        wrapMode: Text.WordWrap
                    }

                    Loader {
                        id: control
                        Layout.fillWidth: true
                        sourceComponent: {
                            switch (row.modelData.kind) {
                            case "text": return readOnlyControl
                            case "input": return inputControl
                            case "multiline": return multilineControl
                            case "select": return selectControl
                            case "action": return actionControl
                            default: return null
                            }
                        }
                    }

                    Label {
                        Layout.fillWidth: true
                        visible: row.invalidEdit
                        text: qsTr("Use at most %1 characters.").arg(row.valueLimit)
                        color: Theme.danger
                        font.pixelSize: Theme.fontCaption
                        textFormat: Text.PlainText
                        wrapMode: Text.WordWrap
                        objectName: "modPanelLimit-" + row.modelData.id
                    }

                    Component {
                        id: readOnlyControl
                        Label {
                            objectName: "modPanelControl-" + row.modelData.id
                            text: row.remoteValue
                            textFormat: Text.PlainText
                            color: Theme.textPrimary
                            font.pixelSize: Theme.fontLabel
                            wrapMode: Text.Wrap
                        }
                    }

                    Component {
                        id: inputControl
                        TextField {
                            id: field
                            property bool modified: false
                            objectName: "modPanelControl-" + row.modelData.id
                            enabled: row.interactive
                            Accessible.name: row.modelData.label
                            color: Theme.textPrimary
                            font.pixelSize: Theme.fontLabel
                            selectionColor: Theme.primary
                            selectedTextColor: Theme.background
                            leftPadding: Theme.spacingMedium
                            rightPadding: Theme.spacingMedium
                            maximumLength: page.maximumValueLength
                            selectByMouse: true
                            background: PanelFieldBackground { focused: field.activeFocus }

                            function commit() {
                                if (modified && enabled) {
                                    modified = false
                                    if (text !== row.remoteValue)
                                        row.dispatch(text)
                                }
                            }

                            Component.onCompleted: text = row.remoteValue
                            onTextEdited: modified = true
                            onEditingFinished: commit()
                            Connections {
                                target: row
                                function onRemoteValueChanged() {
                                    if (!field.modified)
                                        field.text = row.remoteValue
                                }
                                function onVisibleChanged() {
                                    if (!row.visible) {
                                        field.modified = false
                                        field.text = row.remoteValue
                                    }
                                }
                            }
                        }
                    }

                    Component {
                        id: multilineControl
                        TextArea {
                            id: area
                            property bool modified: false
                            readonly property bool invalidEdit: text.length > row.valueLimit
                            objectName: "modPanelControl-" + row.modelData.id
                            enabled: row.interactive
                            Accessible.name: row.modelData.label
                            color: Theme.textPrimary
                            font.pixelSize: Theme.fontLabel
                            selectionColor: Theme.primary
                            selectedTextColor: Theme.background
                            textFormat: TextEdit.PlainText
                            wrapMode: TextEdit.Wrap
                            padding: Theme.spacingMedium
                            implicitHeight: Math.max(Theme.controlHeight * 2,
                                                     contentHeight + topPadding + bottomPadding)
                            selectByMouse: true
                            background: PanelFieldBackground { focused: area.activeFocus }

                            function commit() {
                                if (modified && enabled && !invalidEdit) {
                                    modified = false
                                    if (text !== row.remoteValue)
                                        row.dispatch(text)
                                }
                            }

                            Component.onCompleted: text = row.remoteValue
                            onTextChanged: if (activeFocus && text !== row.remoteValue) modified = true
                            onActiveFocusChanged: if (!activeFocus) commit()
                            Connections {
                                target: row
                                function onRemoteValueChanged() {
                                    if (!area.modified)
                                        area.text = row.remoteValue
                                }
                                function onVisibleChanged() {
                                    if (!row.visible) {
                                        area.modified = false
                                        area.text = row.remoteValue
                                    }
                                }
                            }
                        }
                    }

                    Component {
                        id: selectControl
                        AppComboBox {
                            id: picker
                            readonly property int remoteIndex: model.findIndex(option => option.value === row.remoteValue)
                            objectName: "modPanelControl-" + row.modelData.id
                            enabled: row.interactive
                            Accessible.name: row.modelData.label
                            textRole: "label"
                            valueRole: "value"
                            model: {
                                const source = row.rowState?.options || []
                                const options = []
                                for (let index = 0; index < source.length; ++index) {
                                    const option = source[index]
                                    options.push({ value: option.value, label: option.label })
                                }
                                return options
                            }
                            currentIndex: remoteIndex
                            useMobileDelegate: false
                            delegate: mobileDelegate
                            onActivated: index => {
                                if (page.commitEdits())
                                    row.dispatch(valueAt(index))
                                else
                                    currentIndex = Qt.binding(() => picker.remoteIndex)
                            }
                        }
                    }

                    Component {
                        id: actionControl
                        AppButton {
                            objectName: "modPanelControl-" + row.modelData.id
                            enabled: row.interactive
                            text: row.modelData.label
                            ToolTip.visible: false
                            ToolTip.text: ""
                            onClicked: if (page.commitEdits()) row.dispatch(null)
                        }
                    }
                }
            }

            Item {
                Layout.fillWidth: true
                implicitHeight: Theme.spacingMedium
            }
        }
    }

    component PanelFieldBackground: Rectangle {
        required property bool focused
        implicitHeight: Theme.controlHeight
        radius: Theme.radiusSmall
        color: Theme.surfaceElevated
        border.width: 1
        border.color: focused ? Theme.primary : Theme.outline
    }
}
