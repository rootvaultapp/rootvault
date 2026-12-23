import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Dialogs
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import io.github.rootvaultapp.Rootvault

// Import a Rootvault export or a file from another password manager.
ReadablePage {
    id: page
    title: "Import"
    property string path: ""
    property bool encrypted: false
    property bool busy: false

    function win() { return applicationWindow() }

    Component.onCompleted: openDialog.open()
    Component.onDestruction: pass.text = ""

    function picked(url) {
        path = url
        error.text = ""
        win().call("inspectImport", { path: url }, function(r) {
            encrypted = r.encrypted
            if (encrypted)
                pass.forceActiveFocus()
            else
                run()
        }, function(e) { error.text = e })
    }

    function run() {
        if (path === "") return
        busy = true
        error.text = ""
        win().call("import", { path: path, pass: encrypted ? pass.text : "" }, function(msg) {
            busy = false
            win().pageStack.layers.pop()
            win().message("Imported", msg)
        }, function(e) {
            busy = false
            error.text = e
        })
    }

    actions: [
        Kirigami.Action {
            text: "Choose a file…"
            icon.name: "document-open"
            onTriggered: openDialog.open()
        },
        Kirigami.Action {
            text: "Import"
            icon.name: "document-import"
            visible: page.encrypted
            enabled: !page.busy && pass.text !== ""
            onTriggered: page.run()
        }
    ]

    FileDialog {
        id: openDialog
        title: "Import a file"
        fileMode: FileDialog.OpenFile
        onAccepted: page.picked(selectedFile.toString())
    }

    ColumnLayout {
        spacing: Kirigami.Units.largeSpacing
        Kirigami.InlineMessage {
            id: error
            Layout.fillWidth: true
            type: Kirigami.MessageType.Error
            visible: text !== ""
        }
        QQC2.Label {
            Layout.fillWidth: true
            wrapMode: Text.Wrap
            visible: page.path === ""
            text: "Choose a Rootvault export (.rootvault, JSON or CSV) or an export of another password manager."
            opacity: 0.7
        }
        Kirigami.FormLayout {
            Layout.fillWidth: true
            visible: page.encrypted
            QQC2.Label {
                Kirigami.FormData.label: "File:"
                text: decodeURIComponent(page.path.replace(/^file:\/\//, ""))
                elide: Text.ElideMiddle
                Layout.maximumWidth: Kirigami.Units.gridUnit * 24
            }
            Kirigami.PasswordField {
                id: pass
                Kirigami.FormData.label: "Passphrase:"
                placeholderText: "The passphrase this export was made with"
                onAccepted: page.run()
            }
        }
        QQC2.BusyIndicator { Layout.alignment: Qt.AlignHCenter; visible: page.busy; running: visible }
    }
}
