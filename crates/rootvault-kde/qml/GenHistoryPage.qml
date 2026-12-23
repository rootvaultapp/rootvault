import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import io.github.rootvaultapp.Rootvault

// The values generated lately on any device of the vault, newest first.
ReadablePage {
    id: page
    title: "Generated values"
    property var entries: []
    readonly property bool readOnly: Controller.view !== "" && JSON.parse(Controller.view).readOnly

    function win() { return applicationWindow() }
    function load() { entries = JSON.parse(Controller.query("genHistory", "{}")) }
    Component.onCompleted: load()

    actions: [
        Kirigami.Action {
            text: "Clear"
            icon.name: "edit-clear-history"
            visible: page.entries.length > 0 && !page.readOnly
            onTriggered: page.win().confirm("Clear the generator history?", "The list is cleared on every device of this vault.", "Clear", true, function(yes) {
                if (yes)
                    page.win().call("clearGenHistory", {}, function() {
                        page.load()
                        page.win().toast("Generator history cleared.")
                    })
            })
        }
    ]

    header: QQC2.Label {
        padding: Kirigami.Units.largeSpacing
        leftPadding: page.sideSpace + padding
        rightPadding: leftPadding
        wrapMode: Text.Wrap
        text: "Values you copied or used from the generator, newest first. They are kept so a password that was generated but not saved is not lost."
        opacity: 0.7
    }

    ListView {
        id: list
        model: page.entries
        Kirigami.PlaceholderMessage {
            anchors.centerIn: parent
            width: parent.width - Kirigami.Units.gridUnit * 4
            visible: list.count === 0
            text: "Nothing generated yet"
        }
        delegate: QQC2.ItemDelegate {
            id: row
            required property var modelData
            required property int index
            property string shown: ""
            width: page.columnWidth
            anchors.horizontalCenter: parent?.horizontalCenter
            contentItem: RowLayout {
                ColumnLayout {
                    Layout.fillWidth: true
                    spacing: 0
                    QQC2.Label {
                        Layout.fillWidth: true
                        text: row.modelData.secret ? (row.shown !== "" ? row.shown : "••••••••••") : row.modelData.value
                        font.family: "monospace"
                        elide: Text.ElideRight
                        textFormat: Text.PlainText
                    }
                    QQC2.Label {
                        text: row.modelData.kind + " · " + Qt.formatDateTime(new Date(row.modelData.ms), "yyyy-MM-dd hh:mm")
                        opacity: 0.7
                        font: Kirigami.Theme.smallFont
                    }
                }
                QQC2.ToolButton {
                    visible: row.modelData.secret
                    icon.name: row.shown !== "" ? "view-hidden" : "view-visible"
                    text: row.shown !== "" ? "Hide" : "Show"
                    display: QQC2.AbstractButton.IconOnly
                    QQC2.ToolTip.text: text
                    QQC2.ToolTip.visible: hovered
                    onClicked: row.shown = row.shown !== "" ? "" : JSON.parse(Controller.query("genHistoryValue", JSON.stringify({ index: row.index }))).value
                }
                QQC2.ToolButton {
                    icon.name: "edit-copy"
                    text: "Copy"
                    display: QQC2.AbstractButton.IconOnly
                    QQC2.ToolTip.text: text
                    QQC2.ToolTip.visible: hovered
                    onClicked: {
                        const e = JSON.parse(Controller.query("genHistoryValue", JSON.stringify({ index: row.index })))
                        if (e) Controller.copyText(e.value, e.secret, "Value")
                    }
                }
            }
        }
    }
}
