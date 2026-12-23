import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import io.github.rootvaultapp.Rootvault

// The vault's tags: show a tag's items, rename, recolor, delete, add.
ReadablePage {
    id: page
    title: "Tags"
    property var info: ({ tags: [], readOnly: true, nextColor: "gray" })

    function win() { return applicationWindow() }
    function load() {
        info = JSON.parse(Controller.query("tags", "{}"))
        newColor.selected = info.nextColor
    }
    Component.onCompleted: load()
    Connections {
        target: Controller
        function onRevisionChanged() { page.load() }
    }

    function add() {
        const name = newName.text.trim()
        if (name === "") return
        win().call("addTag", { name: name, color: newColor.selected || "gray" }, function() { newName.text = "" })
    }

    header: QQC2.Label {
        padding: Kirigami.Units.largeSpacing
        leftPadding: page.sideSpace + padding
        rightPadding: leftPadding
        wrapMode: Text.Wrap
        opacity: 0.7
        text: page.info.tags.length === 0 ? "No tags yet. Add one below, or in an item's form." : "Click a tag to show its items."
    }

    footer: QQC2.ToolBar {
        visible: !page.info.readOnly
        leftPadding: page.sideSpace + Kirigami.Units.smallSpacing
        rightPadding: leftPadding
        contentItem: RowLayout {
            QQC2.TextField {
                id: newName
                Layout.fillWidth: true
                placeholderText: "New tag"
                onAccepted: page.add()
            }
            ColorPicker { id: newColor }
            QQC2.Button {
                text: "Add"
                icon.name: "list-add"
                enabled: newName.text.trim() !== ""
                onClicked: page.add()
            }
        }
    }

    ListView {
        model: page.info.tags
        delegate: QQC2.ItemDelegate {
            id: row
            required property var modelData
            width: page.columnWidth
            anchors.horizontalCenter: parent?.horizontalCenter
            onClicked: {
                const vault = page.win().pageStack.get(0)
                page.win().pageStack.layers.pop()
                if (vault && vault.filterTag) vault.filterTag(row.modelData.id)
            }
            contentItem: RowLayout {
                TagChip { name: row.modelData.name; tagColor: row.modelData.color }
                QQC2.Label {
                    Layout.fillWidth: true
                    text: row.modelData.count + (row.modelData.count === 1 ? " item" : " items")
                    opacity: 0.7
                }
                QQC2.ToolButton {
                    visible: !page.info.readOnly
                    icon.name: "document-edit"
                    text: "Rename or recolor"
                    display: QQC2.AbstractButton.IconOnly
                    QQC2.ToolTip.text: text
                    QQC2.ToolTip.visible: hovered
                    onClicked: tagDialog.edit(row.modelData.name, row.modelData.color, function(name, color) {
                        page.win().call("updateTag", { old: row.modelData.name, name: name, color: color })
                    })
                }
                QQC2.ToolButton {
                    visible: !page.info.readOnly
                    icon.name: "edit-delete"
                    text: "Delete this tag"
                    display: QQC2.AbstractButton.IconOnly
                    QQC2.ToolTip.text: text
                    QQC2.ToolTip.visible: hovered
                    onClicked: page.win().confirm("Delete the tag “" + row.modelData.name + "”?", "The items keep their other tags; none is deleted.", "Delete", true, function(yes) {
                        if (yes) page.win().call("removeTag", { name: row.modelData.name })
                    })
                }
            }
        }
    }

    TagDialog { id: tagDialog }
}
