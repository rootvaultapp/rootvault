import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami

// Rename or recolor a tag. `done(name, color)` is called on Save.
Kirigami.Dialog {
    id: dialog
    title: "Tag"
    property var done: null
    standardButtons: Kirigami.Dialog.Cancel
    preferredWidth: Kirigami.Units.gridUnit * 22

    function edit(name, color, callback) {
        nameField.text = name
        const palette = applicationWindow().tagColorNames.indexOf(color || "gray") >= 0
        picker.selected = palette ? (color || "gray") : ""
        hex.text = palette ? "" : color
        done = callback
        open()
        nameField.forceActiveFocus()
    }

    customFooterActions: [
        Kirigami.Action {
            text: "Save"
            icon.name: "document-save"
            enabled: nameField.text.trim() !== ""
            onTriggered: {
                dialog.close()
                if (dialog.done) dialog.done(nameField.text.trim(), hex.text.trim() !== "" ? hex.text.trim().toLowerCase() : (picker.selected || "gray"))
            }
        }
    ]

    Kirigami.FormLayout {
        QQC2.TextField { id: nameField; Kirigami.FormData.label: "Name:" }
        ColorPicker {
            id: picker
            Kirigami.FormData.label: "Color:"
            // A palette color replaces a typed one.
            onSelectedChanged: if (selected !== "") hex.text = ""
        }
        QQC2.TextField {
            id: hex
            Kirigami.FormData.label: "Or a custom color:"
            placeholderText: "#rrggbb"
            validator: RegularExpressionValidator { regularExpression: /^#?[0-9a-fA-F]{0,6}$/ }
            onTextEdited: if (text.trim() !== "") picker.selected = ""
        }
    }
}
