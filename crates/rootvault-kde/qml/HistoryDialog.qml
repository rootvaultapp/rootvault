import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import io.github.rootvaultapp.Rootvault

// Every earlier value of the item's title and fields, newest first.
Kirigami.Dialog {
    id: dialog
    title: "History"
    property string itemId: ""
    property var groups: []
    property bool canRestore: false
    property bool trashed: false
    preferredWidth: Kirigami.Units.gridUnit * 28
    preferredHeight: Kirigami.Units.gridUnit * 30
    standardButtons: Kirigami.Dialog.Close
    padding: Kirigami.Units.largeSpacing

    function openFor(id) {
        itemId = id
        const h = JSON.parse(Controller.history(id)) || {}
        groups = h.groups || []
        canRestore = !!h.canRestore
        trashed = !!h.trashed
        open()
    }

    function note(e) {
        const t = applicationWindow().moment(e.ms)
        return e.current ? "current · " + t : (e.lost ? t + " · lost a concurrent edit" : t)
    }

    // Make an earlier version current again; the current one goes into the history.
    function putBack(key, version, label) {
        applicationWindow().call("putBack", { id: itemId, key: key, version: version }, function() {
            applicationWindow().toast(label + ": earlier value restored.")
            dialog.close()
        })
    }

    ColumnLayout {
        spacing: Kirigami.Units.largeSpacing
        QQC2.Label {
            visible: dialog.trashed
            Layout.fillWidth: true
            wrapMode: Text.Wrap
            text: "Restore the item from the trash to put an earlier value back."
        }
        Repeater {
            model: dialog.groups
            ColumnLayout {
                id: group
                required property var modelData
                Layout.fillWidth: true
                Kirigami.Heading { level: 4; text: group.modelData.label }
                Repeater {
                    model: group.modelData.entries
                    RowLayout {
                        id: entry
                        required property var modelData
                        required property int index
                        readonly property string shownValue: modelData.date ? applicationWindow().showDate(modelData.value) : modelData.value
                        Layout.fillWidth: true
                        ColumnLayout {
                            Layout.fillWidth: true
                            spacing: 0
                            QQC2.Label {
                                Layout.fillWidth: true
                                text: entry.modelData.secret ? "••••••••••" : entry.shownValue
                                elide: Text.ElideRight
                                textFormat: Text.PlainText
                            }
                            QQC2.Label { text: dialog.note(entry.modelData); opacity: 0.7; font: Kirigami.Theme.smallFont }
                        }
                        QQC2.ToolButton {
                            visible: group.modelData.key !== "" && !entry.modelData.removed && (entry.modelData.secret || entry.modelData.value !== "")
                            icon.name: "edit-copy"
                            text: "Copy " + group.modelData.label.toLowerCase()
                            display: QQC2.AbstractButton.IconOnly
                            QQC2.ToolTip.text: text
                            QQC2.ToolTip.visible: hovered
                            onClicked: entry.modelData.date ? Controller.copyText(entry.shownValue, false, group.modelData.label)
                                : Controller.copyHistory(dialog.itemId, group.modelData.key, entry.index, group.modelData.label)
                        }
                        QQC2.ToolButton {
                            visible: dialog.canRestore && !entry.modelData.current
                            icon.name: "edit-undo"
                            text: "Restore"
                            QQC2.ToolTip.text: "Make this the current value again"
                            QQC2.ToolTip.visible: hovered
                            onClicked: dialog.putBack(group.modelData.key, entry.modelData.version, group.modelData.label)
                        }
                    }
                }
            }
        }
    }
}
