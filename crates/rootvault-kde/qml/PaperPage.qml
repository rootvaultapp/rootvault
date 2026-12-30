import QtCore
import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Dialogs
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import io.github.rootvaultapp.Rootvault

// Make a paper backup: the form, then printing it and writing down its key.
ReadablePage {
    id: page
    maxContentWidth: Kirigami.Units.gridUnit * 40
    title: "Paper backup"
    property bool busy: false
    property string note: ""
    // The finished backup ("paperCreate"): { key, pages, steps, file }.
    property var made: null
    // Printed or saved.
    property bool out: false
    property bool keyChecked: false
    // Typing the key from the paper; the key is hidden meanwhile.
    property bool checking: false
    readonly property bool hasKey: made !== null && made.key !== ""

    function win() { return applicationWindow() }

    function options() {
        return { name: nameField.text, key: keyBox.currentIndex, protect: protect.checked, split: split.checked, need: need.value, of: of.value }
    }
    readonly property var risk: JSON.parse(Controller.query("paperRisk", JSON.stringify(options())))

    function create() {
        if (busy)
            return
        busy = true
        error.text = ""
        win().call("paperCreate", Object.assign({ letter: sizeBox.currentIndex === 1, password: master.text }, options()), function(r) {
            busy = false
            master.text = ""
            made = r
            flickable.contentY = 0
        }, function(e) {
            busy = false
            error.text = e
            master.forceActiveFocus()
        })
    }

    function close() {
        made = null
        win().call("paperDone", {})
        win().pageStack.layers.pop()
    }

    // The key and the sheet are gone once this page closes.
    onBackRequested: (event) => {
        if (busy) {
            event.accepted = true
            return
        }
        if (!made)
            return
        event.accepted = true
        leave()
    }
    function leave() {
        if (out && (!hasKey || keyChecked))
            close()
        else
            leaveDialog.open()
    }

    Component.onCompleted: win().call("paperDefaults", {}, function(d) {
        nameField.text = d.name
        note = d.note
        sizeBox.currentIndex = d.letter ? 1 : 0
    })
    Component.onDestruction: master.text = ""

    Connections {
        target: Controller
        function onPaperPrinted(printed, error) {
            printButton.enabled = true
            if (printed)
                page.out = true
            else if (error !== "")
                page.win().message("Cannot print", error + "\n\nSave the backup as a PDF and print that instead.")
        }
    }

    FileDialog {
        id: saveDialog
        title: "Save the paper backup"
        fileMode: FileDialog.SaveFile
        nameFilters: ["PDF (*.pdf)"]
        defaultSuffix: "pdf"
        currentFolder: StandardPaths.writableLocation(StandardPaths.DocumentsLocation)
        onAccepted: page.win().call("paperSave", { path: selectedFile.toString() }, function() {
            page.out = true
            page.win().toast("Saved. Delete the file once it is printed.")
        }, function(e) { page.win().message("Cannot save the PDF", e) })
    }

    Kirigami.PromptDialog {
        id: leaveDialog
        preferredWidth: Kirigami.Units.gridUnit * 28
        title: "Is the paper backup finished?"
        subtitle: !page.out ? "The backup was not printed or saved yet, and it cannot be shown again."
            : page.hasKey ? "The key is never shown again. Without it the backup is worthless."
            : "The backup cannot be printed again."
        standardButtons: Kirigami.Dialog.NoButton
        customFooterActions: [
            Kirigami.Action {
                text: "Go back"
                icon.name: "go-previous"
                onTriggered: leaveDialog.close()
            },
            Kirigami.Action {
                text: "Discard the backup"
                icon.name: "edit-delete"
                onTriggered: {
                    leaveDialog.close()
                    page.win().call("paperDiscard", {}, function() {
                        page.close()
                        page.win().toast("The paper backup was removed again.")
                    }, function(e) { page.win().message("Cannot remove the backup", e + "\n\nRemove it later in the device list.") })
                }
            },
            Kirigami.Action {
                text: "It is finished"
                icon.name: "dialog-ok"
                visible: page.out
                onTriggered: {
                    leaveDialog.close()
                    page.close()
                }
            }
        ]
    }

    ColumnLayout {
        spacing: Kirigami.Units.largeSpacing

        // ---- the form
        QQC2.Label {
            Layout.fillWidth: true
            wrapMode: Text.Wrap
            visible: !page.made
            text: "A printed sheet with a QR code that can add a new device when all others are lost. It holds no entries, only the way to them."
        }
        Kirigami.FormLayout {
            Layout.fillWidth: true
            visible: !page.made
            enabled: !page.busy

            QQC2.Switch {
                id: protect
                text: "Protect with the current master password"
                checked: true
            }
            QQC2.Label {
                Layout.maximumWidth: Kirigami.Units.gridUnit * 24
                wrapMode: Text.Wrap
                opacity: 0.7
                text: "Restoring asks for the master password as it is today, also after you change it."
            }
            QQC2.ComboBox {
                id: keyBox
                Kirigami.FormData.label: "Handwritten key:"
                Layout.minimumWidth: Kirigami.Units.gridUnit * 14
                model: ["On the sheet", "On a page of its own", "None"]
            }
            QQC2.Label {
                Layout.maximumWidth: Kirigami.Units.gridUnit * 24
                wrapMode: Text.Wrap
                opacity: 0.7
                text: "You write it down; the printer never gets it."
            }
            QQC2.Switch {
                id: split
                text: "Split over several sheets"
            }
            QQC2.SpinBox {
                id: of
                visible: split.checked
                Kirigami.FormData.label: "Sheets to print:"
                from: 2
                to: 255
                value: 3
                editable: true
            }
            QQC2.SpinBox {
                id: need
                visible: split.checked
                Kirigami.FormData.label: "Sheets needed to restore:"
                from: 2
                to: 255
                value: 2
                editable: true
            }
            QQC2.TextField {
                id: nameField
                Kirigami.FormData.label: "Name in the device list:"
            }
            QQC2.ComboBox {
                id: sizeBox
                Kirigami.FormData.label: "Paper:"
                model: ["A4", "Letter"]
            }
        }
        Kirigami.InlineMessage {
            Layout.fillWidth: true
            visible: !page.made
            type: page.risk.ok ? Kirigami.MessageType.Information : Kirigami.MessageType.Error
            text: page.risk.text
        }
        Kirigami.InlineMessage {
            Layout.fillWidth: true
            visible: !page.made && page.note !== ""
            type: Kirigami.MessageType.Warning
            text: page.note
        }
        Kirigami.FormLayout {
            Layout.fillWidth: true
            visible: !page.made
            Kirigami.PasswordField {
                id: master
                enabled: !page.busy
                Kirigami.FormData.label: "Master password:"
                onAccepted: page.create()
            }
        }
        Kirigami.InlineMessage {
            id: error
            Layout.fillWidth: true
            type: Kirigami.MessageType.Error
            visible: text !== "" && !page.made
        }
        RowLayout {
            Layout.alignment: Qt.AlignHCenter
            visible: !page.made
            QQC2.BusyIndicator { running: page.busy; visible: page.busy }
            QQC2.Button {
                text: "Create"
                highlighted: true
                enabled: !page.busy && page.risk.ok
                onClicked: page.create()
            }
        }

        // ---- the finished backup
        Kirigami.Heading {
            Layout.fillWidth: true
            level: 3
            wrapMode: Text.Wrap
            visible: page.made !== null
            text: !page.made ? "" : page.made.pages === 1 ? "1. Print the sheet, at actual size."
                : "1. Print the " + page.made.pages + " pages, each on its own paper, at actual size."
        }
        RowLayout {
            Layout.alignment: Qt.AlignHCenter
            visible: page.made !== null
            QQC2.Button {
                id: printButton
                text: "Print…"
                icon.name: "document-print"
                highlighted: true
                onClicked: {
                    enabled = false
                    Controller.printPaper()
                }
            }
            QQC2.Button {
                text: "Save as PDF…"
                icon.name: "document-save"
                onClicked: {
                    saveDialog.selectedFile = saveDialog.currentFolder + "/" + encodeURIComponent(page.made.file)
                    saveDialog.open()
                }
            }
        }
        Kirigami.Heading {
            Layout.fillWidth: true
            Layout.topMargin: Kirigami.Units.largeSpacing
            level: 3
            wrapMode: Text.Wrap
            visible: page.hasKey
            text: "2. Write down this key. It is shown only now."
        }
        Kirigami.AbstractCard {
            Layout.fillWidth: true
            visible: page.hasKey
            contentItem: QQC2.Label {
                id: keyLabel
                text: page.checking ? "Hidden while you check it" : page.made ? page.made.key : ""
                opacity: page.checking ? 0.7 : 1
                textFormat: Text.PlainText
                horizontalAlignment: Text.AlignHCenter
                wrapMode: Text.Wrap
                font.family: page.checking ? Kirigami.Theme.defaultFont.family : "monospace"
                font.bold: !page.checking
                font.pointSize: Kirigami.Theme.defaultFont.pointSize * (page.checking ? 1 : 1.5)
            }
        }
        Repeater {
            model: page.made ? page.made.steps : []
            QQC2.Label {
                required property string modelData
                Layout.fillWidth: true
                wrapMode: Text.Wrap
                textFormat: Text.PlainText
                text: "• " + page.win().datesIn(modelData)
            }
        }
        Kirigami.FormLayout {
            Layout.fillWidth: true
            visible: page.hasKey
            // With the key in view, typing it would only copy it from the screen.
            QQC2.Button {
                id: beginCheck
                Kirigami.FormData.label: "Check what you wrote (optional):"
                visible: !page.checking
                text: "Check what I wrote…"
                onClicked: {
                    page.checking = true
                    checkField.forceActiveFocus()
                }
            }
            RowLayout {
                Kirigami.FormData.label: "Check what you wrote (optional):"
                visible: page.checking
                QQC2.TextField {
                    id: checkField
                    Layout.minimumWidth: Kirigami.Units.gridUnit * 16
                    placeholderText: "Type the key from the paper"
                    onAccepted: checkButton.clicked()
                    onTextChanged: checkResult.text = ""
                }
                QQC2.Button {
                    id: checkButton
                    text: "Check"
                    onClicked: {
                        const r = JSON.parse(Controller.query("paperCheckKey", JSON.stringify({ key: checkField.text })))
                        page.keyChecked = r.ok
                        checkResult.type = r.ok ? Kirigami.MessageType.Positive : Kirigami.MessageType.Error
                        checkResult.text = r.text
                    }
                }
                QQC2.Button {
                    text: "Show the key again"
                    onClicked: {
                        checkField.text = ""
                        page.checking = false
                        beginCheck.forceActiveFocus()
                    }
                }
            }
        }
        Kirigami.InlineMessage {
            id: checkResult
            Layout.fillWidth: true
            visible: text !== "" && page.hasKey
        }
        QQC2.Button {
            Layout.alignment: Qt.AlignHCenter
            visible: page.made !== null
            text: "Done"
            highlighted: page.out
            onClicked: page.leave()
        }
    }
}
