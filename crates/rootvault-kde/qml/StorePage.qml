import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Dialogs
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import io.github.rootvaultapp.Rootvault

// Where the vault lives: move it to another store, or log in to the current one again.
ReadablePage {
    id: page
    title: "Vault store"
    property var header_: JSON.parse(Controller.view || "{}")
    property var login: labels(place.text)
    property bool busy: false

    function win() { return applicationWindow() }

    function labels(location) {
        const l = Controller.storeLoginLabels(location.trim())
        return l === "" ? null : l.split("\t")
    }

    function apply() {
        busy = true
        error.text = ""
        win().call("relocate", { place: place.text, user: user.text, secret: secret.text }, function(msg) {
            busy = false
            secret.text = ""
            if (msg !== "") win().toast(msg)
            win().pageStack.layers.pop()
        }, function(e) {
            busy = false
            error.text = e
        })
    }

    Component.onDestruction: secret.text = ""

    actions: [
        Kirigami.Action {
            text: "Apply"
            icon.name: "dialog-ok-apply"
            enabled: !page.busy && !page.header_.readOnly
            onTriggered: page.apply()
        }
    ]

    FolderDialog {
        id: folderDialog
        title: "Vault folder"
        onAccepted: place.text = decodeURIComponent(selectedFolder.toString().replace(/^file:\/\//, ""))
    }

    ColumnLayout {
        spacing: Kirigami.Units.largeSpacing
        QQC2.Label {
            Layout.fillWidth: true
            wrapMode: Text.Wrap
            text: "The vault is stored at " + (page.header_.store || "") + ".\n\nEnter another folder or address to move it there: an empty one is set up, and what the current store holds is copied. Do this on every device. Or keep the address and enter a new password to log in again."
        }
        Kirigami.InlineMessage {
            id: error
            Layout.fillWidth: true
            type: Kirigami.MessageType.Error
            visible: text !== ""
        }
        Kirigami.FormLayout {
            Layout.fillWidth: true
            RowLayout {
                Kirigami.FormData.label: "Folder or address:"
                QQC2.TextField {
                    id: place
                    text: page.header_.store || ""
                    Layout.preferredWidth: Kirigami.Units.gridUnit * 20
                    onAccepted: page.apply()
                }
                QQC2.Button {
                    icon.name: "document-open-folder"
                    text: "Choose a folder"
                    display: QQC2.AbstractButton.IconOnly
                    QQC2.ToolTip.text: text
                    QQC2.ToolTip.visible: hovered
                    onClicked: folderDialog.open()
                }
            }
            QQC2.TextField {
                id: user
                visible: page.login !== null
                Kirigami.FormData.label: (page.login ? page.login[0] : "User name") + ":"
                text: page.header_.storeUser || ""
            }
            Kirigami.PasswordField {
                id: secret
                visible: page.login !== null
                Kirigami.FormData.label: (page.login ? page.login[1] : "Password") + ":"
                onAccepted: page.apply()
            }
            QQC2.Label {
                text: "Addresses: https://… (WebDAV, e.g. Nextcloud with an app password), s3://bucket/…, sftp://host/path"
                wrapMode: Text.Wrap
                opacity: 0.7
                Layout.maximumWidth: Kirigami.Units.gridUnit * 24
            }
            QQC2.BusyIndicator { visible: page.busy; running: visible }
        }
    }
}
