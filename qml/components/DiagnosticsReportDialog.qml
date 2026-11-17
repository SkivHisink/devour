import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import Devour

AppDialog {
    id: dialog
    objectName: "diagnosticsReportDialog"
    required property var controller
    property string resource: ""
    property bool discardAcknowledged: false
    parent: Overlay.overlay
    x: parent ? (parent.width - width) / 2 : 0
    y: parent ? Math.max(0, (parent.height - height) / 2) : 0
    width: parent ? Math.min(parent.width - 2 * Theme.spacingMedium, 440) : 440
    height: parent ? Math.min(parent.height - 2 * Theme.spacingMedium, 720) : 680
    contentWidth: Math.max(1, width - leftPadding - rightPadding)
    modal: true
    focus: true
    title: qsTr("Report a problem")
    standardButtons: Dialog.Close
    onRejected: close()
    onClosed: {
        discardAcknowledged = false
        controller.close()
    }
    onOpened: discardAcknowledged = false

    component ReportConsent: CheckBox {
        id: consentControl
        property Item mobileIndicator: Rectangle {
            visible: Theme.mobilePlatform
            implicitWidth: 24
            implicitHeight: 24
            x: consentControl.leftPadding
            y: (consentControl.height - height) / 2
            radius: Theme.radiusSmall / 2
            color: consentControl.checked ? Theme.primary : Theme.surface
            border.width: 2
            border.color: consentControl.checked ? Theme.primary : Theme.outlineStrong
            AppIcon {
                anchors.centerIn: parent
                width: 16; height: 16
                name: "check"
                color: Theme.background
                visible: consentControl.checked
            }
        }
        Binding { target: consentControl; property: "indicator"; value: consentControl.mobileIndicator; when: Theme.mobilePlatform }
    }

    function stageText(stage) {
        switch (stage) {
        case "dns": return qsTr("DNS")
        case "entry": return qsTr("Entry")
        case "exit": return qsTr("Exit")
        case "connectivity": return qsTr("Connectivity test")
        default: return qsTr("Unavailable")
        }
    }

    function resultText(result) {
        switch (result) {
        case "waiting": return qsTr("Not checked")
        case "running": return qsTr("Checking…")
        case "ok": return qsTr("Passed")
        case "failed": return qsTr("Failed")
        case "timeout": return qsTr("Timed out")
        case "skipped": return qsTr("Not measured")
        default: return qsTr("Not checked")
        }
    }

    function reasonText(reason) {
        switch (reason) {
        case "none": return ""
        case "no_session": return qsTr("There is no active VPN session to check.")
        case "unsupported_platform": return qsTr("Connection checks are unavailable on this platform.")
        case "unsupported_protocol": return qsTr("Connection checks are unavailable for this protocol.")
        case "capability_unavailable": return qsTr("The installed VPN service does not support this check.")
        case "stale": return qsTr("The available observation is too old to report a result.")
        case "cancelled": return qsTr("The check was cancelled.")
        case "account_changed": return qsTr("The account changed. Start a new check.")
        case "route_changed": return qsTr("The VPN session changed. Start a new check.")
        case "unproven_binding": return qsTr("The check could not be bound to the current VPN route.")
        case "inconclusive_proxy": return qsTr("The connection test could not establish a conclusive result.")
        case "partial_fault_domain": return qsTr("Only part of the connection path could be measured.")
        case "budget_exhausted": return qsTr("The check reached its time limit.")
        case "invalid_observation": return qsTr("No validated measurement is available.")
        default: return qsTr("This stage could not be measured.")
        }
    }

    function errorText(error) {
        switch (error) {
        case "none": return ""
        case "capability_unavailable": return qsTr("Diagnostics are unavailable with the current VPN service.")
        case "authentication_required": return qsTr("Activate an access key before sending a report.")
        case "session_changed": return qsTr("The account or VPN session changed. Review a new report before sending.")
        case "unsupported_upload_protocol": return qsTr("Report sending is unavailable for this protocol.")
        case "invalid_package": return qsTr("A safe report could not be prepared. Run a new check.")
        case "pending_conflict": return qsTr("An earlier report is unresolved. Retry it or acknowledge discarding the saved operation.")
        case "storage_failure": return qsTr("The report could not be saved safely. Nothing new was sent.")
        case "daily_limit": return qsTr("The daily report limit has been reached. Try again later.")
        case "transport_failure": return qsTr("The server reply was not received. The saved report can be retried after you review it.")
        case "request_in_progress": return qsTr("The report is still being processed. Review the saved report before retrying.")
        case "invalid_response": return qsTr("The server response could not be validated. No ticket is available.")
        case "verification_failed": return qsTr("The report confirmation could not be verified. No ticket is available.")
        case "receipt_expired": return qsTr("The server returned an expired confirmation. The report may have been delivered, but no verified ticket is available.")
        case "idempotency_conflict": return qsTr("The saved report conflicts with the server operation. No new report was sent.")
        case "clipboard_unavailable": return qsTr("The ticket could not be copied. You can select the code below.")
        case "cancelled": return qsTr("The operation was cancelled.")
        default: return qsTr("Diagnostics could not continue. Review the result and try again.")
        }
    }

    Connections {
        target: dialog.controller
        function onChanged() {
            // An acknowledgment never survives a new result, packet or scope.
            dialog.discardAcknowledged = false
        }
    }
    background: Rectangle {
        color: Theme.surfaceElevated
        radius: Theme.radiusMedium
        border.color: Theme.outline
    }
    contentItem: ScrollView {
        id: reportScroll
        objectName: "diagnosticsReportScroll"
        clip: true
        contentWidth: availableWidth
        ScrollBar.horizontal.policy: ScrollBar.AlwaysOff

        ColumnLayout {
            width: reportScroll.availableWidth
            spacing: Theme.spacingSmall

            Label {
                objectName: "diagnosticsReportExplanation"
                Layout.fillWidth: true
                text: qsTr("Opening this window collects and sends nothing. Check uses the current VPN session without changing your connection or protection. Sending requires your explicit consent. A report contains only the information in the preview, without keys, addresses or full logs, and is kept by Devour support for up to seven days.")
                textFormat: Text.PlainText
                wrapMode: Text.WordWrap
                color: Theme.textPrimary
            }

            AppButton {
                objectName: "diagnosticsCheckButton"
                Layout.fillWidth: true
                text: dialog.controller.checking ? qsTr("Checking…") : qsTr("Check connection")
                enabled: dialog.controller.canCheck
                onClicked: dialog.controller.startCheck()
            }

            Repeater {
                model: dialog.controller.stages
                delegate: ColumnLayout {
                    required property var modelData
                    objectName: "diagnosticStage-" + modelData.stage
                    Layout.fillWidth: true
                    spacing: Theme.spacingTiny

                    RowLayout {
                        Layout.fillWidth: true
                        Label {
                            Layout.fillWidth: true
                            text: dialog.stageText(modelData.stage)
                            textFormat: Text.PlainText
                            color: Theme.textPrimary
                            wrapMode: Text.WordWrap
                        }
                        Label {
                            objectName: "diagnosticResult-" + modelData.stage
                            text: dialog.resultText(modelData.result)
                            textFormat: Text.PlainText
                            color: modelData.result === "ok" ? Theme.primary
                                : modelData.result === "failed" || modelData.result === "timeout"
                                ? Theme.warning : Theme.textSecondary
                        }
                    }
                    Label {
                        objectName: "diagnosticReason-" + modelData.stage
                        Layout.fillWidth: true
                        visible: text.length > 0
                        text: dialog.reasonText(modelData.reason)
                        textFormat: Text.PlainText
                        color: Theme.textSecondary
                        wrapMode: Text.WordWrap
                    }
                    Label {
                        objectName: "diagnosticDuration-" + modelData.stage
                        visible: modelData.durationMs !== null && modelData.durationMs !== undefined
                            && (modelData.result !== "skipped" || modelData.durationMs > 0)
                        text: qsTr("Measured duration: %1 ms").arg(modelData.durationMs === null
                            || modelData.durationMs === undefined ? 0 : modelData.durationMs)
                        textFormat: Text.PlainText
                        color: Theme.textSecondary
                        font.pixelSize: Theme.fontCaption
                    }
                }
            }

            ReportConsent {
                id: countersCheckbox
                objectName: "diagnosticsCountersCheckBox"
                Layout.fillWidth: true
                Layout.minimumWidth: 0
                text: qsTr("Include optional traffic and switch counters")
                checked: dialog.controller.includeCounters
                enabled: !dialog.controller.busy && !dialog.controller.pending
                onClicked: dialog.controller.includeCounters = checked
                contentItem: Label {
                    text: countersCheckbox.text
                    leftPadding: countersCheckbox.indicator.width + countersCheckbox.spacing
                    wrapMode: Text.WordWrap
                    color: Theme.textPrimary
                }
            }

            AppButton {
                objectName: "diagnosticsPrepareButton"
                Layout.fillWidth: true
                text: qsTr("Prepare report preview")
                enabled: dialog.controller.canPreparePreview
                onClicked: dialog.controller.preparePreview()
            }

            Label {
                Layout.fillWidth: true
                visible: dialog.controller.previewAvailable
                text: qsTr("This is the exact report that will be sent. The consent:true field describes a confirmed submission; it does not replace your consent below.")
                textFormat: Text.PlainText
                wrapMode: Text.WordWrap
                color: Theme.textSecondary
            }

            ScrollView {
                id: previewScroll
                objectName: "diagnosticsPreviewScroll"
                Layout.fillWidth: true
                Layout.preferredHeight: 200
                visible: dialog.controller.previewAvailable
                clip: true
                contentWidth: availableWidth
                ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
                TextArea {
                    objectName: "diagnosticsPreviewText"
                    width: previewScroll.availableWidth
                    text: dialog.controller.preview
                    readOnly: true
                    selectByMouse: true
                    textFormat: Text.PlainText
                    wrapMode: TextEdit.WrapAnywhere
                    color: Theme.textPrimary
                }
            }

            ReportConsent {
                id: consentCheckbox
                objectName: "diagnosticsConsentCheckBox"
                Layout.fillWidth: true
                Layout.minimumWidth: 0
                visible: dialog.controller.previewAvailable
                text: qsTr("I consent to send exactly this report to Devour support")
                checked: dialog.controller.consent
                enabled: !dialog.controller.busy
                onClicked: dialog.controller.consent = checked
                contentItem: Label {
                    text: consentCheckbox.text
                    leftPadding: consentCheckbox.indicator.width + consentCheckbox.spacing
                    wrapMode: Text.WordWrap
                    color: Theme.textPrimary
                }
            }

            AppButton {
                objectName: "diagnosticsSendButton"
                Layout.fillWidth: true
                visible: dialog.controller.previewAvailable && !dialog.controller.pending
                text: qsTr("Send report")
                enabled: dialog.controller.canSend
                onClicked: dialog.controller.send()
            }

            Label {
                objectName: "diagnosticsPendingExplanation"
                Layout.fillWidth: true
                visible: dialog.controller.pending
                text: qsTr("The report may already have been delivered. Closing or cancelling only stops this local attempt. Retry uses the same saved report; discarding removes the local saved operation and does not delete the server copy.")
                textFormat: Text.PlainText
                wrapMode: Text.WordWrap
                color: Theme.warning
            }

            AppButton {
                objectName: "diagnosticsRetryButton"
                Layout.fillWidth: true
                visible: dialog.controller.pending
                text: qsTr("Retry saved report")
                enabled: dialog.controller.canRetry
                onClicked: dialog.controller.retry()
            }

            ReportConsent {
                id: discardCheckbox
                objectName: "diagnosticsDiscardCheckBox"
                Layout.fillWidth: true
                Layout.minimumWidth: 0
                visible: dialog.controller.canDiscardPending
                text: qsTr("I understand that the report may already have been delivered")
                checked: dialog.discardAcknowledged
                onClicked: dialog.discardAcknowledged = checked
                contentItem: Label {
                    text: discardCheckbox.text
                    leftPadding: discardCheckbox.indicator.width + discardCheckbox.spacing
                    wrapMode: Text.WordWrap
                    color: Theme.textPrimary
                }
            }

            AppButton {
                objectName: "diagnosticsDiscardButton"
                Layout.fillWidth: true
                visible: dialog.controller.canDiscardPending
                text: qsTr("Discard local saved report")
                enabled: dialog.discardAcknowledged && dialog.controller.canDiscardPending
                onClicked: {
                    dialog.controller.discardPending(dialog.discardAcknowledged)
                    dialog.discardAcknowledged = false
                }
            }

            Label {
                objectName: "diagnosticsError"
                Layout.fillWidth: true
                visible: dialog.controller.error !== "none"
                text: dialog.errorText(dialog.controller.error)
                textFormat: Text.PlainText
                wrapMode: Text.WordWrap
                color: Theme.warning
            }

            TextArea {
                objectName: "diagnosticsTicket"
                Layout.fillWidth: true
                visible: dialog.controller.ticket.length > 0
                text: qsTr("Support ticket: %1").arg(dialog.controller.ticket)
                textFormat: Text.PlainText
                readOnly: true
                selectByMouse: true
                wrapMode: TextEdit.WrapAnywhere
                color: Theme.textPrimary
            }

            Label {
                objectName: "diagnosticsRetention"
                Layout.fillWidth: true
                visible: !!dialog.controller.retentionUntil
                text: dialog.controller.retentionUntil
                    ? qsTr("Report retained until %1").arg(dialog.controller.retentionUntil.toLocaleDateString(Qt.locale(), Locale.ShortFormat)) : ""
                textFormat: Text.PlainText
                wrapMode: Text.WordWrap
                color: Theme.textSecondary
            }

            Label {
                objectName: "diagnosticsHistoricalReceipt"
                Layout.fillWidth: true
                visible: dialog.controller.receiptHistorical
                text: qsTr("This ticket was verified earlier. Its retention date has not been extended.")
                textFormat: Text.PlainText
                wrapMode: Text.WordWrap
                color: Theme.textSecondary
            }

            AppButton {
                objectName: "diagnosticsCopyTicketButton"
                Layout.fillWidth: true
                visible: dialog.controller.ticket.length > 0
                text: qsTr("Copy ticket")
                enabled: dialog.controller.canCopyTicket
                onClicked: dialog.controller.copyTicket()
            }

            AppButton {
                objectName: "diagnosticsCancelButton"
                Layout.fillWidth: true
                visible: dialog.controller.canCancel
                text: qsTr("Cancel operation")
                onClicked: dialog.controller.cancel()
            }
        }
    }
}
