import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import Devour

// What happens to the user's data, told before the app can be used. The App
// Store requires this screen for VPN apps (guideline 5.4). It must agree with
// docs/PRIVACY.md.
StackView {
    id: notice

    signal accepted()

    background: Rectangle {
        color: Theme.background
    }

    component Fact: ColumnLayout {
        id: fact

        property string title: ""
        property string body: ""

        Layout.fillWidth: true
        spacing: Theme.spacingTiny

        Label {
            Layout.fillWidth: true
            text: fact.title
            color: Theme.textPrimary
            font.pixelSize: Theme.fontLabel
            font.bold: true
            wrapMode: Text.WordWrap
        }

        Label {
            Layout.fillWidth: true
            text: fact.body
            color: Theme.textSecondary
            font.pixelSize: Theme.fontBody
            wrapMode: Text.WordWrap
        }
    }

    Component {
        id: policyComponent

        PrivacyPage {
            onBackRequested: notice.pop()
        }
    }

    initialItem: Page {
        background: Rectangle {
            color: Theme.background
        }

        header: PageHeader {
            title: qsTr("Your data in Devour")
            backVisible: false
        }

        ColumnLayout {
            anchors.fill: parent
            spacing: Theme.spacingSmall

            ScrollView {
                id: scroll

                Layout.fillWidth: true
                Layout.fillHeight: true
                clip: true
                contentWidth: availableWidth
                ScrollBar.horizontal.policy: ScrollBar.AlwaysOff

                ColumnLayout {
                    width: Math.max(0, scroll.availableWidth - Theme.spacingLarge * 2)
                    x: Theme.spacingLarge
                    spacing: Theme.spacingMedium

                    Fact {
                        title: qsTr("We collect nothing")
                        body: qsTr("Devour has no analytics, no advertising and no automatic crash reports. We do not sell, use or disclose any data to third parties.")
                    }

                    Fact {
                        title: qsTr("Stays on this device")
                        body: qsTr("Your keys and settings. Keys are kept in the protected storage of the system.")
                    }

                    Fact {
                        title: qsTr("Goes to your provider")
                        body: qsTr("You add the server or key yourself. Whoever runs it receives your IP address, the version of the app and the identifiers of this device, and carries your VPN traffic. What they keep is set by their own policy.")
                    }

                    Fact {
                        title: qsTr("Goes to Cloudflare")
                        body: qsTr("With VLESS and Hysteria2, the names of the sites you open are looked up through Cloudflare DNS inside the VPN. Cloudflare sees the server's address instead of yours.")
                    }

                    Fact {
                        Layout.bottomMargin: Theme.spacingMedium
                        title: qsTr("Problem reports")
                        body: qsTr("A report is sent to your provider only after you see its contents and agree.")
                    }
                }
            }

            AppButton {
                objectName: "privacyNoticePolicyButton"
                Layout.fillWidth: true
                Layout.topMargin: Theme.spacingSmall
                Layout.leftMargin: Theme.spacingLarge
                Layout.rightMargin: Theme.spacingLarge
                text: qsTr("Read the privacy policy")
                onClicked: notice.push(policyComponent)
            }

            AppButton {
                objectName: "privacyNoticeAcceptButton"
                Layout.fillWidth: true
                Layout.leftMargin: Theme.spacingLarge
                Layout.rightMargin: Theme.spacingLarge
                Layout.bottomMargin: Theme.spacingLarge
                highlighted: true
                text: qsTr("Understood, continue")
                onClicked: notice.accepted()
            }
        }
    }
}
