import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import Devour

// The privacy policy, built into the app from docs/PRIVACY*.md. It is written
// in Russian and English; every other interface language gets the English one.
Page {
    id: page

    readonly property string policyLanguage: Qt.locale().name.startsWith("ru") ? "ru" : "en"

    signal backRequested()

    background: Rectangle {
        color: Theme.background
    }

    // The document opens with its own title.
    header: PageHeader {
        onBackClicked: page.backRequested()
    }

    // Only loads the file. Markdown links take the program-wide palette colour,
    // dark blue on the dark background, so the Label below colours them itself.
    TextEdit {
        id: source

        visible: false
        textFormat: TextEdit.PlainText
        textDocument.source: Qt.resolvedUrl("../privacy/" + page.policyLanguage + ".md")
    }

    ScrollView {
        id: scroll

        anchors.fill: parent
        clip: true
        contentWidth: availableWidth
        ScrollBar.horizontal.policy: ScrollBar.AlwaysOff

        Label {
            objectName: "privacyPolicyText"
            x: Theme.spacingLarge
            width: Math.max(0, scroll.availableWidth - Theme.spacingLarge * 2)
            bottomPadding: Theme.spacingLarge
            // Reading source.text before the file is loaded keeps it empty.
            text: source.length === 0 ? "" : source.getText(0, source.length).replace(
                /\[([^\]]+)\]\((https:[^)]+)\)/g,
                `<a href="$2" style="color:${Theme.primary}">$1</a>`)
            textFormat: Text.MarkdownText
            color: Theme.textPrimary
            font.pixelSize: Theme.fontLabel
            wrapMode: Text.Wrap
            Accessible.name: qsTr("Privacy policy")
            onLinkActivated: link => Qt.openUrlExternally(link)

            HoverHandler {
                enabled: parent.hoveredLink.length > 0
                cursorShape: Qt.PointingHandCursor
            }
        }
    }
}
