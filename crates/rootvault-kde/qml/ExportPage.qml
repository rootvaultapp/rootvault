import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Dialogs
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import io.github.rootvaultapp.Rootvault

// Export the vault's items to an encrypted file, or to plain JSON / CSV.
ReadablePage {
    id: page
    title: "Export"
    property var header_: JSON.parse(Controller.view || "{}")
    property var tags: (header_.tags || []).map(function(t) { return t.name }).sort(function(a, b) { return a.toLowerCase().localeCompare(b.toLowerCase()) })
    property bool busy: false
    readonly property var formats: ["encrypted", "json", "csv"]
    readonly property bool encrypted: format.currentIndex === 0

    function win() { return applicationWindow() }

    function start() {
        error.text = ""
        if (encrypted && pass.text === "") {
            error.text = "Choose a passphrase for the file."
            return
        }
        if (encrypted && pass.text !== pass2.text) {
            error.text = "The passphrases differ."
            return
        }
        const date = Qt.formatDate(new Date(), "yyyy-MM-dd")
        const ext = ["rootvault", "json", "csv"][format.currentIndex]
        saveDialog.selectedFile = "file:///" + (header_.name || "vault").replace(/[\/\\]/g, "-") + "-" + date + "." + ext
        saveDialog.open()
    }

    Component.onDestruction: {
        pass.text = ""
        pass2.text = ""
    }

    actions: [
        Kirigami.Action {
            text: "Export…"
            icon.name: "document-export"
            enabled: !page.busy
            onTriggered: page.start()
        }
    ]

    FileDialog {
        id: saveDialog
        title: "Export to"
        fileMode: FileDialog.SaveFile
        onAccepted: {
            page.busy = true
            page.win().call("export", {
                path: selectedFile.toString(),
                format: page.formats[format.currentIndex],
                pass: page.encrypted ? pass.text : "",
                query: query.text,
                tag: tag.currentIndex > 0 ? page.tags[tag.currentIndex - 1] : "",
            }, function(msg) {
                page.busy = false
                page.win().pageStack.layers.pop()
                page.win().message("Exported", msg)
            }, function(e) {
                page.busy = false
                error.text = e
            })
        }
    }

    ColumnLayout {
        spacing: Kirigami.Units.largeSpacing
        Kirigami.InlineMessage {
            Layout.fillWidth: true
            type: Kirigami.MessageType.Warning
            visible: !page.encrypted
            text: "This file is NOT encrypted: it holds your passwords in plain text. Only you can read it (mode 0600); delete it when you no longer need it."
        }
        Kirigami.InlineMessage {
            id: error
            Layout.fillWidth: true
            type: Kirigami.MessageType.Error
            visible: text !== ""
        }
        Kirigami.FormLayout {
            Layout.fillWidth: true
            Kirigami.Separator { Kirigami.FormData.isSection: true; Kirigami.FormData.label: "File" }
            QQC2.ComboBox {
                id: format
                Kirigami.FormData.label: "Format:"
                model: ["Encrypted (.rootvault)", "JSON — not encrypted", "CSV — not encrypted"]
            }
            Kirigami.PasswordField {
                id: pass
                visible: page.encrypted
                Kirigami.FormData.label: "Passphrase for the file:"
            }
            Kirigami.PasswordField {
                id: pass2
                visible: page.encrypted
                Kirigami.FormData.label: "Repeat the passphrase:"
                onAccepted: page.start()
            }
            Kirigami.Separator { Kirigami.FormData.isSection: true; Kirigami.FormData.label: "Items" }
            QQC2.TextField {
                id: query
                Kirigami.FormData.label: "Only items matching:"
                placeholderText: "Empty: all"
            }
            QQC2.ComboBox {
                id: tag
                Kirigami.FormData.label: "Only items with the tag:"
                model: ["Any tag"].concat(page.tags)
            }
            QQC2.Label {
                text: "Leave both empty to export everything in “" + (page.header_.name || "") + "” outside the trash."
                opacity: 0.7
                wrapMode: Text.Wrap
                Layout.maximumWidth: Kirigami.Units.gridUnit * 24
            }
            QQC2.BusyIndicator { visible: page.busy; running: visible }
        }
    }
}
