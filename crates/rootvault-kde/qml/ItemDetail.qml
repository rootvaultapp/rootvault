import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import io.github.rootvaultapp.Rootvault

// The selected item: title, type, tags and its fields with copy, show and open buttons.
ColumnLayout {
    id: detail
    property var item: null
    readonly property string mask: "••••••••••"
    spacing: Kirigami.Units.largeSpacing

    Kirigami.PlaceholderMessage {
        Layout.fillWidth: true
        Layout.topMargin: Kirigami.Units.gridUnit * 6
        visible: detail.item === null
        icon.name: "dialog-password"
        text: "No item selected"
    }

    ColumnLayout {
        Layout.fillWidth: true
        // The copy buttons stay near their values in a wide window.
        Layout.maximumWidth: Kirigami.Units.gridUnit * 40
        Layout.alignment: Qt.AlignHCenter
        Layout.margins: Kirigami.Units.gridUnit
        visible: detail.item !== null
        spacing: Kirigami.Units.largeSpacing

        ColumnLayout {
            spacing: Kirigami.Units.smallSpacing
            Kirigami.Heading {
                Layout.fillWidth: true
                text: detail.item ? detail.item.title : ""
                wrapMode: Text.Wrap
            }
            QQC2.Label {
                text: detail.item ? detail.item.sub : ""
                opacity: 0.7
            }
            TagChips { tags: detail.item ? detail.item.tags : []; Layout.fillWidth: true }
        }

        Kirigami.InlineMessage {
            Layout.fillWidth: true
            visible: detail.item !== null && detail.item.conflict
            type: Kirigami.MessageType.Warning
            text: "This item was changed on two devices at the same time. The newer value was kept; the other one is in the history."
            actions: [
                Kirigami.Action {
                    text: "OK"
                    onTriggered: applicationWindow().call("ackConflict", { id: detail.item.id })
                }
            ]
        }

        Repeater {
            model: detail.item ? detail.item.fields : []
            delegate: RowLayout {
                id: fieldRow
                required property var modelData
                property bool shown: false
                property string revealed: ""
                Layout.fillWidth: true
                spacing: Kirigami.Units.smallSpacing

                ColumnLayout {
                    Layout.fillWidth: true
                    spacing: 0
                    QQC2.Label {
                        text: fieldRow.modelData.label
                        opacity: 0.7
                        font: Kirigami.Theme.smallFont
                    }
                    Kirigami.SelectableLabel {
                        id: valueLabel
                        Layout.fillWidth: true
                        wrapMode: Text.Wrap
                        textFormat: Text.PlainText
                        // A masked value cannot be selected.
                        selectByMouse: fieldRow.modelData.kind !== "secret" || fieldRow.shown
                        font.family: fieldRow.modelData.kind === "secret" && fieldRow.shown ? "monospace" : Kirigami.Theme.defaultFont.family
                        text: fieldRow.modelData.kind === "secret" ? (fieldRow.shown ? fieldRow.revealed : detail.mask)
                            : fieldRow.modelData.kind === "totp" ? totpText.text
                            : fieldRow.modelData.kind === "date" ? applicationWindow().showDate(fieldRow.modelData.value)
                            : fieldRow.modelData.value
                    }
                    QtObject {
                        id: totpText
                        property string text: fieldRow.modelData.kind === "totp" && detail.item ? Controller.totp(detail.item.id, fieldRow.modelData.key) : ""
                    }
                    Timer {
                        running: fieldRow.modelData.kind === "totp" && detail.item !== null
                        repeat: true
                        interval: 1000
                        onTriggered: totpText.text = Controller.totp(detail.item.id, fieldRow.modelData.key)
                    }
                }
                QQC2.ToolButton {
                    visible: fieldRow.modelData.kind === "secret"
                    icon.name: fieldRow.shown ? "view-hidden" : "view-visible"
                    text: fieldRow.shown ? "Hide" : "Show"
                    display: QQC2.AbstractButton.IconOnly
                    QQC2.ToolTip.text: text
                    QQC2.ToolTip.visible: hovered
                    onClicked: {
                        fieldRow.shown = !fieldRow.shown
                        fieldRow.revealed = fieldRow.shown ? Controller.reveal(detail.item.id, fieldRow.modelData.key) : ""
                    }
                }
                QQC2.ToolButton {
                    visible: !!fieldRow.modelData.open
                    icon.name: "internet-services"
                    text: "Open (Ctrl+U)"
                    display: QQC2.AbstractButton.IconOnly
                    QQC2.ToolTip.text: text
                    QQC2.ToolTip.visible: hovered
                    onClicked: Qt.openUrlExternally(fieldRow.modelData.open)
                }
                QQC2.ToolButton {
                    visible: fieldRow.modelData.copy
                    icon.name: "edit-copy"
                    text: fieldRow.modelData.kind === "totp" ? "Copy the code (Ctrl+T)" : "Copy " + fieldRow.modelData.label.toLowerCase()
                    display: QQC2.AbstractButton.IconOnly
                    QQC2.ToolTip.text: text
                    QQC2.ToolTip.visible: hovered
                    onClicked: fieldRow.modelData.kind === "date" ? Controller.copyText(valueLabel.text, false, fieldRow.modelData.label)
                        : Controller.copyField(detail.item.id, fieldRow.modelData.key, fieldRow.modelData.kind === "totp" ? "One-time code" : fieldRow.modelData.label)
                }
                QQC2.ToolButton {
                    visible: fieldRow.modelData.kind === "secret"
                    icon.name: "insert-link"
                    text: "Copy the secret reference (rv://…) for rootvault run and inject"
                    display: QQC2.AbstractButton.IconOnly
                    QQC2.ToolTip.text: text
                    QQC2.ToolTip.visible: hovered
                    onClicked: Controller.copyItem(detail.item.id, "reference:" + fieldRow.modelData.key)
                }
            }
        }

        // Where a login is offered for autofill (logins only).
        RowLayout {
            Layout.fillWidth: true
            visible: detail.item !== null && !!detail.item.autofill
            spacing: Kirigami.Units.smallSpacing
            ColumnLayout {
                Layout.fillWidth: true
                spacing: 0
                QQC2.Label {
                    text: "Autofill"
                    opacity: 0.7
                    font: Kirigami.Theme.smallFont
                }
                Kirigami.SelectableLabel {
                    Layout.fillWidth: true
                    wrapMode: Text.Wrap
                    textFormat: Text.PlainText
                    text: detail.item && detail.item.autofill ? detail.item.autofill.text : ""
                }
            }
            QQC2.Button {
                visible: detail.item !== null && !detail.item.readOnly && !detail.item.trashed
                text: "Change…"
                flat: true
                onClicked: ruleDialog.openFor(detail.item)
            }
        }

        QQC2.Label {
            Layout.fillWidth: true
            opacity: 0.6
            font: Kirigami.Theme.smallFont
            text: detail.item ? "Created " + applicationWindow().moment(detail.item.created) + " · id " + detail.item.shortId : ""
        }
    }

    Kirigami.Dialog {
        id: ruleDialog
        property string itemId: ""
        property bool ok: true
        title: "Where to offer this login"
        padding: Kirigami.Units.largeSpacing
        preferredWidth: Kirigami.Units.gridUnit * 26
        standardButtons: Kirigami.Dialog.Cancel
        customFooterActions: [
            Kirigami.Action {
                text: "Save"
                icon.name: "document-save"
                enabled: ruleDialog.ok
                onTriggered: ruleDialog.save()
            }
        ]
        function openFor(item) {
            itemId = item.id
            choiceBox.model = JSON.parse(Controller.query("ruleChoices", "{}"))
            choiceBox.currentIndex = item.autofill.choice
            patternField.text = item.autofill.pattern
            check()
            open()
        }
        function save() {
            if (!ok) return
            applicationWindow().call("setRule", { id: itemId, choice: choiceBox.currentIndex, pattern: patternField.text })
            close()
        }
        function check() {
            if (!itemId) return
            const r = JSON.parse(Controller.query("ruleCheck", JSON.stringify({ id: itemId, choice: choiceBox.currentIndex, pattern: patternField.text })))
            ok = r.ok
            note.text = r.note
        }
        ColumnLayout {
            spacing: Kirigami.Units.largeSpacing
            QQC2.Label {
                Layout.fillWidth: true
                Layout.preferredWidth: Kirigami.Units.gridUnit * 24
                wrapMode: Text.Wrap
                text: "Browsers and apps offer a login only on pages that fit this rule. You still pick it each time."
            }
            Kirigami.FormLayout {
                Layout.fillWidth: true
                QQC2.ComboBox {
                    id: choiceBox
                    Kirigami.FormData.label: "Offer on:"
                    textRole: "label"
                    onActivated: ruleDialog.check()
                }
                QQC2.TextField {
                    id: patternField
                    Kirigami.FormData.label: "Address or pattern:"
                    Layout.fillWidth: true
                    Layout.minimumWidth: Kirigami.Units.gridUnit * 14
                    visible: choiceBox.currentIndex >= 0 && !!choiceBox.model && choiceBox.model[choiceBox.currentIndex].pattern
                    onTextChanged: ruleDialog.check()
                    onAccepted: ruleDialog.save()
                }
            }
            QQC2.Label {
                id: note
                Layout.fillWidth: true
                Layout.preferredWidth: Kirigami.Units.gridUnit * 24
                wrapMode: Text.Wrap
                opacity: 0.7
            }
        }
    }
}
