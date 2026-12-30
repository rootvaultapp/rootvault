import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import io.github.rootvaultapp.Rootvault

// One field of the item form, with the input its kind needs.
RowLayout {
    id: row
    required property int index
    required property var model
    property var editor: null
    readonly property string kind: model.kind
    readonly property bool area: model.hidden || kind === "multiline"

    function setValue(v) {
        row.model.value = v
        editor.dirty = true
    }

    function win() { return applicationWindow() }

    // A field of one line.
    Kirigami.ActionTextField {
        id: line
        visible: !row.area && !["bool", "secret", "totp", "date"].includes(row.kind)
        Layout.fillWidth: true
        text: row.model.value
        onTextEdited: row.setValue(text)
        onAccepted: row.editor.submit()
    }
    Loader {
        active: row.kind === "date"
        visible: active
        Layout.fillWidth: true
        sourceComponent: DateField {
            initial: row.model.value
            onEdited: (value) => row.setValue(value)
            onAccepted: row.editor.submit()
        }
    }
    Kirigami.PasswordField {
        id: secret
        visible: !row.area && (row.kind === "secret" || row.kind === "totp")
        Layout.fillWidth: true
        text: row.model.value
        placeholderText: row.kind === "totp" ? "Setup key or otpauth:// address" : ""
        onTextEdited: row.setValue(text)
        onAccepted: row.editor.submit()
    }
    QQC2.Label {
        id: strength
        visible: !row.area && row.kind === "secret" && note.label !== ""
        property var note: row.kind === "secret" && !row.area ? JSON.parse(Controller.strength(row.model.value)) : ({ label: "" })
        text: note.label
        color: note.level === 0 ? Kirigami.Theme.negativeTextColor : note.level === 1 ? Kirigami.Theme.neutralTextColor : Kirigami.Theme.positiveTextColor
        font: Kirigami.Theme.smallFont
        QQC2.ToolTip.text: note.tooltip || ""
        QQC2.ToolTip.visible: strengthHover.hovered && note.tooltip !== ""
        HoverHandler { id: strengthHover }
    }
    QQC2.ToolButton {
        visible: !row.area && row.kind === "secret"
        icon.name: "view-refresh"
        text: "Generate"
        display: QQC2.AbstractButton.IconOnly
        QQC2.ToolTip.text: text
        QQC2.ToolTip.visible: hovered
        onClicked: row.win().pageStack.layers.push(Qt.resolvedUrl("GeneratorPage.qml"), { insert: function(v) { row.setValue(v) } })
    }
    // Usernames used often, or generate one.
    QQC2.ToolButton {
        visible: row.model.name === "username" && !row.area
        icon.name: "view-more-symbolic"
        text: "Usernames you use often, or generate one"
        display: QQC2.AbstractButton.IconOnly
        QQC2.ToolTip.text: text
        QQC2.ToolTip.visible: hovered
        onClicked: {
            usernameMenu.choices = JSON.parse(Controller.usernames())
            usernameMenu.popup()
        }
        QQC2.Menu {
            id: usernameMenu
            property var choices: []
            Repeater {
                model: usernameMenu.choices
                QQC2.MenuItem {
                    required property string modelData
                    text: modelData
                    onTriggered: row.setValue(modelData)
                }
            }
            QQC2.MenuItem {
                text: "Generate a username…"
                onTriggered: row.win().pageStack.layers.push(Qt.resolvedUrl("GeneratorPage.qml"), { kind: "username", insert: function(v) { row.setValue(v) } })
            }
        }
    }
    // The user's addresses, or generate one for this site.
    QQC2.ToolButton {
        visible: row.kind === "email"
        icon.name: "view-more-symbolic"
        text: "Your addresses, or generate one for this site"
        display: QQC2.AbstractButton.IconOnly
        QQC2.ToolTip.text: text
        QQC2.ToolTip.visible: hovered
        onClicked: {
            emailMenu.info = JSON.parse(Controller.emails(row.editor.urlValue()))
            emailMenu.popup()
        }
        QQC2.Menu {
            id: emailMenu
            property var info: ({ list: [], catchAll: "" })
            Repeater {
                model: emailMenu.info.list
                QQC2.MenuItem {
                    required property string modelData
                    text: modelData
                    onTriggered: row.setValue(modelData)
                }
            }
            QQC2.MenuItem {
                visible: emailMenu.info.catchAll !== ""
                height: visible ? implicitHeight : 0
                text: "Random address @" + emailMenu.info.catchAll
                onTriggered: row.setValue(Controller.catchAllAddress(emailMenu.info.catchAll))
            }
            QQC2.MenuItem {
                text: "More (set up your addresses)…"
                onTriggered: row.win().pageStack.layers.push(Qt.resolvedUrl("GeneratorPage.qml"), { kind: "email", site: emailMenu.info.site || "", insert: function(v) { row.setValue(v) } })
            }
        }
    }

    // Yes / No.
    QQC2.Switch {
        visible: row.kind === "bool"
        checked: row.model.value === "yes"
        onToggled: row.setValue(checked ? "yes" : "no")
    }

    // Several lines; a secret of several lines (a private key) stays hidden until shown.
    ColumnLayout {
        visible: row.area
        Layout.fillWidth: true
        RowLayout {
            visible: row.model.hidden
            QQC2.Label {
                Layout.fillWidth: true
                opacity: 0.7
                text: {
                    const v = row.model.value.replace(/\s+$/, "")
                    const n = v === "" ? 0 : v.split("\n").length
                    return n === 0 ? "Empty. Show it to type, or paste." : n === 1 ? "Hidden" : "Hidden (" + n + " lines)"
                }
            }
            QQC2.ToolButton {
                id: showArea
                checkable: true
                icon.name: checked ? "view-hidden" : "view-visible"
                text: checked ? "Hide" : "Show"
                display: QQC2.AbstractButton.IconOnly
                QQC2.ToolTip.text: text
                QQC2.ToolTip.visible: hovered
            }
            QQC2.ToolButton {
                icon.name: "edit-paste"
                text: "Replace with the clipboard's text"
                display: QQC2.AbstractButton.IconOnly
                QQC2.ToolTip.text: text
                QQC2.ToolTip.visible: hovered
                onClicked: {
                    textArea.selectAll()
                    textArea.paste()
                    row.setValue(textArea.text)
                }
            }
        }
        QQC2.TextArea {
            id: textArea
            visible: !row.model.hidden || showArea.checked
            Layout.fillWidth: true
            Layout.minimumHeight: Kirigami.Units.gridUnit * 5
            wrapMode: TextEdit.Wrap
            font.family: row.model.hidden ? "monospace" : Kirigami.Theme.defaultFont.family
            text: row.model.value
            onTextChanged: if (text !== row.model.value) row.setValue(text)
        }
    }

    QQC2.ToolButton {
        visible: row.model.removable
        icon.name: "list-remove"
        text: "Remove this field"
        display: QQC2.AbstractButton.IconOnly
        QQC2.ToolTip.text: text
        QQC2.ToolTip.visible: hovered
        onClicked: {
            row.model.removed = true
            row.editor.dirty = true
        }
    }
}
