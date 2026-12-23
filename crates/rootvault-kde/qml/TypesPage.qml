import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Dialogs
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import io.github.rootvaultapp.Rootvault

// Item types: your own (edit, share as JSON, delete, import) and the built-in ones.
ReadablePage {
    id: page
    title: "Item types"
    property var info: ({ types: [], readOnly: true })
    readonly property var own: info.types.filter(function(t) { return !t.builtin })

    function win() { return applicationWindow() }
    function load() { info = JSON.parse(Controller.query("types", "{}")) }
    Component.onCompleted: load()
    Connections {
        target: Controller
        function onRevisionChanged() { page.load() }
    }

    function exportTo(ids, name) {
        saveDialog.ids = ids
        saveDialog.selectedFile = "file:///" + name
        saveDialog.open()
    }

    function copyJson(id) {
        const r = JSON.parse(Controller.query("exportTypes", JSON.stringify({ ids: [id] })))
        if (r.error) win().toast(r.error)
        else Controller.copyText(r.json, false, "Item type")
    }

    actions: [
        Kirigami.Action {
            text: "New item type"
            icon.name: "list-add"
            visible: !page.info.readOnly
            onTriggered: page.win().pageStack.layers.push(Qt.resolvedUrl("TypeEditorPage.qml"), { typeId: "" })
        },
        Kirigami.Action {
            text: "Import…"
            icon.name: "document-import"
            visible: !page.info.readOnly
            onTriggered: openDialog.open()
        },
        Kirigami.Action {
            text: "Export all…"
            icon.name: "document-export"
            visible: page.own.length > 1
            onTriggered: page.exportTo(page.own.map(function(t) { return t.id }), "item-types.rootvault-type.json")
        }
    ]

    FileDialog {
        id: saveDialog
        property var ids: []
        title: "Export item types to"
        fileMode: FileDialog.SaveFile
        nameFilters: ["Item types (*.json)", "All files (*)"]
        onAccepted: {
            const r = JSON.parse(Controller.query("exportTypes", JSON.stringify({ ids: ids, path: selectedFile.toString() })))
            if (r.error) page.win().message("Cannot write the file", r.error)
            else page.win().toast(r.message)
        }
    }
    FileDialog {
        id: openDialog
        title: "Import item types"
        fileMode: FileDialog.OpenFile
        nameFilters: ["JSON files (*.json)", "All files (*)"]
        onAccepted: page.win().call("importTypes", { path: selectedFile.toString() },
            function(summary) { page.win().message("Item types imported", summary) },
            function(e) { page.win().message("Cannot import the file", e) })
    }

    Component {
        id: typeRow
        QQC2.ItemDelegate {
            id: row
            required property var modelData
            Layout.fillWidth: true
            onClicked: if (!row.modelData.builtin && !page.info.readOnly)
                page.win().pageStack.layers.push(Qt.resolvedUrl("TypeEditorPage.qml"), { typeId: row.modelData.id })
            contentItem: RowLayout {
                ColumnLayout {
                    Layout.fillWidth: true
                    spacing: 0
                    QQC2.Label { text: row.modelData.name; Layout.fillWidth: true; elide: Text.ElideRight }
                    QQC2.Label {
                        Layout.fillWidth: true
                        text: row.modelData.fields.map(function(f) { return f.label }).join(", ")
                        opacity: 0.7
                        font: Kirigami.Theme.smallFont
                        wrapMode: Text.Wrap
                        maximumLineCount: 2
                        elide: Text.ElideRight
                    }
                }
                QQC2.ToolButton {
                    visible: !row.modelData.builtin
                    icon.name: "edit-copy"
                    text: "Copy as JSON to share"
                    display: QQC2.AbstractButton.IconOnly
                    QQC2.ToolTip.text: text
                    QQC2.ToolTip.visible: hovered
                    onClicked: page.copyJson(row.modelData.id)
                }
                QQC2.ToolButton {
                    visible: !row.modelData.builtin
                    icon.name: "document-save-as"
                    text: "Export as a JSON file to share"
                    display: QQC2.AbstractButton.IconOnly
                    QQC2.ToolTip.text: text
                    QQC2.ToolTip.visible: hovered
                    onClicked: page.exportTo([row.modelData.id], row.modelData.fileName)
                }
                QQC2.ToolButton {
                    visible: !row.modelData.builtin && !page.info.readOnly
                    icon.name: "edit-delete"
                    text: "Delete this item type"
                    display: QQC2.AbstractButton.IconOnly
                    QQC2.ToolTip.text: text
                    QQC2.ToolTip.visible: hovered
                    onClicked: page.win().confirm("Delete the item type “" + row.modelData.name + "”?", "Items of this type keep their fields.", "Delete", true, function(yes) {
                        if (yes) page.win().call("removeType", { id: row.modelData.id })
                    })
                }
            }
        }
    }

    ColumnLayout {
        spacing: 0
        QQC2.Label {
            Layout.fillWidth: true
            padding: Kirigami.Units.largeSpacing
            wrapMode: Text.Wrap
            opacity: 0.7
            text: "Types with the fields you choose. They sync with the vault and can be shared as JSON files (names, labels and kinds only, no items)."
        }
        Kirigami.ListSectionHeader { Layout.fillWidth: true; text: "Your item types" }
        QQC2.Label {
            visible: page.own.length === 0
            padding: Kirigami.Units.largeSpacing
            text: "None yet."
            opacity: 0.7
        }
        Repeater {
            model: page.own
            delegate: typeRow
        }
        Kirigami.ListSectionHeader { Layout.fillWidth: true; text: "Built-in" }
        Repeater {
            model: page.info.types.filter(function(t) { return t.builtin })
            delegate: typeRow
        }
    }
}
