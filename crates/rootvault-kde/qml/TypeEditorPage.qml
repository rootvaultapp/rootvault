import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import io.github.rootvaultapp.Rootvault

// Create or change one of your item types: a name and fields with a kind each.
ReadablePage {
    id: page
    property string typeId: ""
    // Go on with a new item of the type once it is saved (from the menu "New").
    property bool thenItem: false
    title: typeId === "" ? "New item type" : "Edit item type"
    readonly property var kinds: [["text", "Text"], ["secret", "Secret"], ["url", "Web address"], ["email", "Email"],
                                  ["totp", "One-time code"], ["multiline", "Multi-line text"], ["bool", "Yes / No"], ["date", "Date"]]

    function win() { return applicationWindow() }

    Component.onCompleted: {
        if (typeId !== "") {
            const all = JSON.parse(Controller.query("types", "{}")).types
            const t = all.find(function(x) { return x.id === typeId })
            if (t) {
                nameField.text = t.name
                checkPasswords.checked = t.checkPasswords
                for (const f of t.fields)
                    fields.append({ key: f.key, label: f.label, kind: f.kind })
            }
        }
        if (fields.count === 0)
            fields.append({ key: "", label: "", kind: "text" })
        nameField.forceActiveFocus()
    }

    function save() {
        const list = []
        for (let i = 0; i < fields.count; i++)
            list.push({ key: fields.get(i).key, label: fields.get(i).label, kind: fields.get(i).kind })
        win().call("saveType", { id: typeId, name: nameField.text, fields: list, checkPasswords: checkPasswords.checked }, function(id) {
            const w = win()
            w.pageStack.layers.pop()
            if (thenItem)
                w.pageStack.layers.push(Qt.resolvedUrl("EditorPage.qml"), { itemId: "", template: id })
        }, function(e) { error.text = e })
    }

    actions: [
        Kirigami.Action { text: "Save"; icon.name: "document-save"; shortcut: "Ctrl+S"; onTriggered: page.save() },
        Kirigami.Action { text: "Cancel"; icon.name: "dialog-cancel"; onTriggered: page.win().closeLayer() }
    ]

    ListModel { id: fields }

    ColumnLayout {
        spacing: Kirigami.Units.largeSpacing
        Kirigami.InlineMessage {
            id: error
            Layout.fillWidth: true
            type: Kirigami.MessageType.Error
            visible: text !== ""
        }
        Kirigami.FormLayout {
            Layout.fillWidth: true
            QQC2.TextField {
                id: nameField
                Kirigami.FormData.label: "Name of the item type:"
                onAccepted: page.save()
            }
            Kirigami.Separator {
                Kirigami.FormData.isSection: true
                Kirigami.FormData.label: "Fields"
            }
            QQC2.Label {
                text: "Removing a field here does not delete its values in existing items."
                opacity: 0.7
                wrapMode: Text.Wrap
                Layout.maximumWidth: Kirigami.Units.gridUnit * 24
            }
            // One column for the rows: FormLayout puts what a Repeater adds later at its end.
            ColumnLayout {
                Repeater {
                    model: fields
                    RowLayout {
                        id: field
                        required property int index
                        required property var model
                        QQC2.TextField {
                            text: field.model.label
                            placeholderText: "Field name"
                            onTextEdited: field.model.label = text
                            Layout.preferredWidth: Kirigami.Units.gridUnit * 12
                        }
                        QQC2.ComboBox {
                            model: page.kinds.map(function(k) { return k[1] })
                            currentIndex: Math.max(0, page.kinds.findIndex(function(k) { return k[0] === field.model.kind }))
                            onActivated: field.model.kind = page.kinds[currentIndex][0]
                        }
                        QQC2.ToolButton {
                            icon.name: "go-up"
                            enabled: field.index > 0
                            text: "Move up"
                            display: QQC2.AbstractButton.IconOnly
                            onClicked: fields.move(field.index, field.index - 1, 1)
                        }
                        QQC2.ToolButton {
                            icon.name: "go-down"
                            enabled: field.index < fields.count - 1
                            text: "Move down"
                            display: QQC2.AbstractButton.IconOnly
                            onClicked: fields.move(field.index, field.index + 1, 1)
                        }
                        QQC2.ToolButton {
                            icon.name: "list-remove"
                            text: "Remove"
                            display: QQC2.AbstractButton.IconOnly
                            onClicked: fields.remove(field.index)
                        }
                    }
                }
                QQC2.Button {
                    text: "Add a field"
                    icon.name: "list-add"
                    onClicked: fields.append({ key: "", label: "", kind: "text" })
                }
            }
            Kirigami.Separator {
                Kirigami.FormData.isSection: true
                Kirigami.FormData.label: "Watchtower"
            }
            QQC2.CheckBox {
                id: checkPasswords
                text: "Check passwords"
                checked: true
            }
            QQC2.Label {
                text: "Watchtower reports weak, reused, old and breached passwords of this type. Switch it off for PINs and codes of physical devices."
                opacity: 0.7
                wrapMode: Text.Wrap
                Layout.maximumWidth: Kirigami.Units.gridUnit * 24
            }
        }
    }
}
