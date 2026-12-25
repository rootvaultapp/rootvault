import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Dialogs
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import io.github.rootvaultapp.Rootvault

// The item form: create an item of a type (`itemId` empty), or edit one.
ReadablePage {
    id: page
    property string itemId: ""
    property string template: ""
    property var form: null
    property bool dirty: false
    property bool busy: false
    property var newTags: []

    title: form ? form.heading : ""

    function win() { return applicationWindow() }

    function load() {
        form = JSON.parse(Controller.editorForm(itemId, template))
        if (!form) {
            win().pageStack.layers.pop()
            return
        }
        titleField.text = form.title
        fields.clear()
        for (const f of form.fields)
            fields.append(Object.assign({ removed: false, initial: f.value }, f))
        tags.clear()
        for (const t of form.tags)
            tags.append(t)
        newColor.selected = form.nextTagColor
        dirty = false
        titleField.forceActiveFocus()
    }

    function fail(msg) {
        error.text = msg
        error.visible = true
    }

    function fieldIndex(name) {
        for (let i = 0; i < fields.count; i++)
            if (fields.get(i).name === name && !fields.get(i).removed) return i
        return -1
    }

    function fieldValue(name) {
        const i = fieldIndex(name)
        return i >= 0 ? fields.get(i).value : ""
    }

    function urlValue() {
        for (let i = 0; i < fields.count; i++) {
            const f = fields.get(i)
            if (f.isUrl && !f.removed) return f.value
        }
        return ""
    }

    function addField() {
        const label = newFieldName.text.trim()
        if (label === "")
            return
        for (let i = 0; i < fields.count; i++) {
            const f = fields.get(i)
            if (!f.removed && (f.label.toLowerCase() === label.toLowerCase() || f.name === label)) {
                fail("This item already has a field named “" + label + "”.")
                return
            }
        }
        const kind = form.kinds[newFieldKind.currentIndex].kind
        fields.append({ name: label, label: label, kind: kind, value: kind === "bool" ? "no" : "", initial: kind === "bool" ? "no" : "",
                        existed: false, removable: true, newCustom: true, hidden: false, isUrl: kind === "url", removed: false })
        newFieldName.text = ""
        dirty = true
    }

    function addTag() {
        const name = newTagName.text.trim()
        if (name === "")
            return
        for (let i = 0; i < tags.count; i++) {
            if (tags.get(i).name.toLowerCase() === name.toLowerCase()) {
                tags.setProperty(i, "on", true)
                newTagName.text = ""
                return
            }
        }
        newTags.push([name, newColor.selected])
        tags.append({ name: name, color: newColor.selected, on: true, isNew: true })
        newTagName.text = ""
        dirty = true
    }

    // Rename or recolor a tag. A tag of the vault changes right away (as in the tag
    // manager); one created in this form changes with the form.
    function editTag(index) {
        const t = tags.get(index)
        const old = t.name, oldColor = t.color
        tagDialog.edit(old, oldColor, function(name, color) {
            for (let i = 0; i < tags.count; i++)
                if (i !== index && tags.get(i).name.toLowerCase() === name.toLowerCase()) {
                    win().toast("The tag “" + name + "” exists.")
                    return
                }
            if (t.isNew) {
                for (const n of newTags)
                    if (n[0] === old) { n[0] = name; n[1] = color }
                tags.setProperty(index, "name", name)
                tags.setProperty(index, "color", color)
                return
            }
            win().call("updateTag", { old: old, name: name !== old ? name : "", color: color !== oldColor ? color : "" }, function() {
                tags.setProperty(index, "name", name)
                tags.setProperty(index, "color", color)
            })
        })
    }

    function generateSsh() {
        const has = ["private_key", "public_key", "fingerprint"].some(function(k) {
            const i = fieldIndex(k)
            return i >= 0 && fields.get(i).value.trim() !== ""
        })
        const go = function() {
            const k = JSON.parse(Controller.generateSsh(titleField.text, fieldValue("passphrase")))
            if (k.error) {
                fail(k.error)
                return
            }
            for (const [name, v] of [["private_key", k.privateKey], ["public_key", k.publicKey], ["fingerprint", k.fingerprint]]) {
                const i = fieldIndex(name)
                if (i >= 0) fields.setProperty(i, "value", v)
            }
            dirty = true
            win().call("recordGenerated", { kind: "ssh", value: k.publicKey })
        }
        if (has)
            win().confirm("Replace the key?", "The private key, public key and fingerprint in this form are replaced. The old key stays in the item's history after saving.", "Replace", true, function(yes) { if (yes) go() })
        else
            go()
    }

    // Values of a Wi-Fi network read from a QR code.
    function fillWifi(r) {
        error.visible = false
        for (const name in r.fields) {
            const i = fieldIndex(name)
            if (i >= 0) fields.setProperty(i, "value", r.fields[name])
        }
        if (titleField.text.trim() === "") titleField.text = r.title
        dirty = true
    }

    function readWifiPicture(path) {
        win().call("wifiReadPicture", { path: path }, function(r) { page.fillWifi(r) }, function(e) { page.fail(e) })
    }

    function submit() {
        if (busy || !form)
            return
        busy = true
        error.visible = false
        const values = [], removed = []
        for (let i = 0; i < fields.count; i++) {
            const f = fields.get(i)
            if (f.removed) {
                if (f.existed) removed.push(f.name)
                continue
            }
            if (f.value === f.initial && !(f.newCustom && f.kind === "bool"))
                continue
            values.push({ name: f.name, value: f.value, kind: f.newCustom ? f.kind : "", url: f.isUrl })
        }
        const chosen = []
        for (let i = 0; i < tags.count; i++)
            if (tags.get(i).on) chosen.push(tags.get(i).name)
        const draft = {
            item: form.isNew ? "" : form.id, template: form.template, title: titleField.text,
            values: values, removed: removed, tags: chosen, newTags: newTags,
            initialTitle: form.title, initialTags: form.initialTags,
        }
        const failed = function(e) {
            busy = false
            fail(e)
        }
        const save = function() {
            win().call("saveDraft", draft, function(id) {
                busy = false
                dirty = false
                clearValues()
                const vault = win().pageStack.get(0)
                win().pageStack.layers.pop()
                if (vault && vault.select) vault.select(id)
                win().toast("Saved.")
            }, failed)
        }
        if (!form.ssh) {
            save()
            return
        }
        // A key and a passphrase that do not fit together: ask first.
        win().call("keyWarning", draft, function(warning) {
            if (!warning) {
                save()
                return
            }
            win().confirm(warning.title, warning.message, "Save anyway", false, function(yes) {
                if (yes) save()
                else busy = false
            })
        }, failed)
    }

    // Typed values don't stay in a closed form.
    function clearValues() {
        for (let i = 0; i < fields.count; i++)
            fields.setProperty(i, "value", "")
    }

    Component.onCompleted: load()
    Component.onDestruction: clearValues()

    // Unsaved changes: ask before leaving.
    onBackRequested: (event) => {
        if (!dirty)
            return
        event.accepted = true
        win().confirm("Discard the changes?", "The item was not saved.", "Discard", true, function(yes) {
            if (yes) {
                dirty = false
                win().pageStack.layers.pop()
            }
        })
    }

    actions: [
        Kirigami.Action {
            text: "Save"
            icon.name: "document-save"
            enabled: !page.busy
            shortcut: "Ctrl+S"
            onTriggered: page.submit()
        },
        Kirigami.Action {
            text: "Cancel"
            icon.name: "dialog-cancel"
            onTriggered: win().closeLayer()
        }
    ]
    Shortcut { sequence: "Ctrl+Return"; onActivated: page.submit() }

    ListModel { id: fields }
    ListModel { id: tags }
    TagDialog { id: tagDialog }
    FileDialog {
        id: pictureDialog
        title: "Open a picture with a Wi-Fi QR code"
        fileMode: FileDialog.OpenFile
        nameFilters: ["Pictures (*.png *.jpg *.jpeg *.webp)"]
        onAccepted: page.readWifiPicture(selectedFile.toString())
    }

    ColumnLayout {
        spacing: Kirigami.Units.largeSpacing

        Kirigami.InlineMessage {
            id: error
            Layout.fillWidth: true
            type: Kirigami.MessageType.Error
            visible: false
        }

        Kirigami.FormLayout {
            id: mainForm
            Layout.fillWidth: true
            twinFormLayouts: [addForm, tagForm]
            QQC2.TextField {
                id: titleField
                Kirigami.FormData.label: "Title:"
                Layout.minimumWidth: Kirigami.Units.gridUnit * 18
                placeholderText: page.form && page.form.hasUrl ? "Empty: taken from the web address" : ""
                onTextEdited: page.dirty = true
                onAccepted: page.submit()
            }
            QQC2.Button {
                visible: page.form !== null && page.form.ssh
                text: "Generate a new key pair (Ed25519)"
                icon.name: "view-refresh"
                onClicked: page.generateSsh()
            }
            QQC2.Button {
                visible: page.form !== null && page.form.template === "wifi"
                text: "Scan a Wi-Fi QR code…"
                icon.name: "camera-photo"
                onClicked: page.win().scan("wifi", "Scan a Wi-Fi QR code",
                    "Hold a Wi-Fi QR code in front of this computer's camera. Android shows it under Settings → Internet → (network) → Share; some routers have it on a sticker.",
                    function(ok, r) { if (ok) page.fillWifi(r); else page.fail(r) })
            }
            QQC2.Button {
                visible: page.form !== null && page.form.template === "wifi"
                text: "Read a Wi-Fi QR code from a picture…"
                icon.name: "document-open"
                onClicked: pictureDialog.open()
            }
            QQC2.Button {
                visible: page.form !== null && page.form.template === "wifi"
                text: "Read a Wi-Fi QR code from a copied screenshot"
                icon.name: "edit-paste"
                onClicked: page.readWifiPicture("")
            }

            Kirigami.Separator { Kirigami.FormData.isSection: true }

            Repeater {
                model: fields
                delegate: FieldEditor {
                    Kirigami.FormData.label: model.label + ":"
                    visible: !model.removed
                    Layout.fillWidth: true
                    editor: page
                }
            }

        }
        Kirigami.FormLayout {
            id: addForm
            Layout.fillWidth: true
            twinFormLayouts: [mainForm, tagForm]
            Kirigami.Separator { Kirigami.FormData.isSection: true; Kirigami.FormData.label: "Add a field" }
            RowLayout {
                Kirigami.FormData.label: "Field name:"
                QQC2.TextField { id: newFieldName; Layout.fillWidth: true; onAccepted: page.addField() }
                QQC2.ComboBox {
                    id: newFieldKind
                    model: page.form ? page.form.kinds : []
                    textRole: "label"
                }
                QQC2.Button { icon.name: "list-add"; text: "Add"; onClicked: page.addField() }
            }
        }
        Kirigami.FormLayout {
            id: tagForm
            Layout.fillWidth: true
            twinFormLayouts: [mainForm, addForm]
            Kirigami.Separator { Kirigami.FormData.isSection: true; Kirigami.FormData.label: "Tags" }
            ColumnLayout {
                Kirigami.FormData.label: "Tags:"
                visible: tags.count > 0
                Repeater {
                    model: tags
                    delegate: RowLayout {
                        required property int index
                        required property var model
                        QQC2.CheckBox {
                            checked: model.on
                            onToggled: {
                                tags.setProperty(index, "on", checked)
                                page.dirty = true
                            }
                        }
                        TagChip { name: model.name; tagColor: model.color }
                        QQC2.ToolButton {
                            icon.name: "document-edit"
                            text: "Rename or recolor this tag"
                            display: QQC2.AbstractButton.IconOnly
                            QQC2.ToolTip.text: text
                            QQC2.ToolTip.visible: hovered
                            onClicked: page.editTag(index)
                        }
                    }
                }
            }
            RowLayout {
                Kirigami.FormData.label: "New tag:"
                QQC2.TextField { id: newTagName; Layout.fillWidth: true; onAccepted: page.addTag() }
                QQC2.Button { icon.name: "list-add"; text: "Add"; onClicked: page.addTag() }
            }
            ColorPicker { id: newColor; Kirigami.FormData.label: "Color of the new tag:" }
        }
    }
}
