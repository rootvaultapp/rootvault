import QtCore
import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Dialogs
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import io.github.rootvaultapp.Rootvault

// A join in progress: waiting for approval through the vault folder, or (a join without
// a shared store) the request as QR codes and a file, and the other device's answer.
ReadablePage {
    id: page
    title: "Join a vault"
    property var joining: ({})
    readonly property bool file: joining.file === true
    property string problem: ""
    property bool polling: false

    function win() { return applicationWindow() }

    actions: [
        Kirigami.Action {
            text: "Vaults"
            icon.name: "go-previous"
            onTriggered: applicationWindow().showPicker()
        }
    ]

    // Ask the vault folder every 2 s whether the request was approved.
    Timer {
        interval: 2000
        repeat: true
        running: !page.file && page.visible
        onTriggered: {
            if (page.polling) return
            page.polling = true
            page.win().call("pollJoin", {}, function(r) {
                page.polling = false
                if (r.kind === "vault") page.win().opened(r)
            }, function(e) {
                page.polling = false
                page.problem = e
            })
        }
    }

    function scanAnswer() {
        win().scan("answer", "Scan the answer", "Hold the answer the other device shows in front of this computer's camera until every part is read.", function(ok, r) {
            if (ok) page.useAnswer("")
            else page.win().message("Cannot use this code", r)
        })
    }

    function useAnswer(folder) {
        win().call("qrAnswer", { folder: folder }, function(r) {
            if (r.kind === "folder") {
                folderDialog.named = r.named
                folderDialog.why = r.why || ""
                folderField.text = folder !== "" ? folder : r.named
                folderDialog.open()
            } else {
                page.win().opened(r)
            }
        }, function(e) { page.win().message("Cannot join", e) })
    }

    function signinChosen(url) {
        storeDialog.path = url
        storeDialog.open()
    }

    FileDialog {
        id: requestSave
        title: "Save the request file"
        fileMode: FileDialog.SaveFile
        currentFolder: StandardPaths.writableLocation(StandardPaths.HomeLocation)
        selectedFile: currentFolder + "/rootvault-new-device.txt"
        onAccepted: page.win().call("saveRequest", { path: selectedFile.toString() }, function(m) { page.win().toast(m) },
            function(e) { page.win().message("Cannot write the file", e) })
    }
    FileDialog {
        id: signinOpen
        title: "Open the sign-in file"
        fileMode: FileDialog.OpenFile
        onAccepted: page.signinChosen(selectedFile.toString())
    }
    FolderDialog {
        id: folderPicker
        title: "Vault folder"
        property var target: null
        onAccepted: target.text = decodeURIComponent(selectedFolder.toString().replace(/^file:\/\//, ""))
    }

    // The vault folder the answer names is not on this computer.
    Kirigami.Dialog {
        id: folderDialog
        property string named: ""
        property string why: ""
        title: "Vault folder on this computer"
        preferredWidth: Kirigami.Units.gridUnit * 28
        standardButtons: Kirigami.Dialog.Cancel
        customFooterActions: [
            Kirigami.Action {
                text: "Join"
                icon.name: "dialog-ok"
                enabled: folderField.text.trim() !== ""
                onTriggered: {
                    folderDialog.close()
                    page.useAnswer(folderField.text.trim())
                }
            }
        ]
        ColumnLayout {
            QQC2.Label {
                Layout.fillWidth: true
                wrapMode: Text.Wrap
                text: "The other device keeps the vault in " + folderDialog.named + ". Pick the same folder on this computer (for example the folder a sync tool keeps up to date here)."
                      + (folderDialog.why !== "" ? "\n\n" + folderDialog.why : "")
            }
            RowLayout {
                QQC2.TextField { id: folderField; Layout.fillWidth: true }
                QQC2.Button {
                    icon.name: "document-open-folder"
                    text: "Choose a folder"
                    display: QQC2.AbstractButton.IconOnly
                    onClicked: { folderPicker.target = folderField; folderPicker.open() }
                }
            }
        }
    }

    // Where the store is on this device, then the second code.
    Kirigami.Dialog {
        id: storeDialog
        property string path: ""
        title: "Vault store on this device"
        preferredWidth: Kirigami.Units.gridUnit * 28
        standardButtons: Kirigami.Dialog.Cancel
        onClosed: storePass.text = ""
        customFooterActions: [
            Kirigami.Action {
                text: "Continue"
                icon.name: "go-next"
                onTriggered: {
                    const args = { path: storeDialog.path, store: storeField.text, user: storeUser.text, pass: storePass.text }
                    storeDialog.close()
                    page.win().call("openSignin", args, function(r) {
                        codeDialog.code = r.code
                        codeDialog.answered = false
                        codeDialog.open()
                    }, function(e) { page.win().message("Cannot use the sign-in file", e) })
                }
            }
        ]
        ColumnLayout {
            QQC2.Label {
                Layout.fillWidth: true
                wrapMode: Text.Wrap
                text: "Leave the folder empty if it has the same path or address as on the other device. A remote store (WebDAV, S3) needs this device's own login."
            }
            Kirigami.FormLayout {
                Layout.fillWidth: true
                RowLayout {
                    Kirigami.FormData.label: "Vault folder or address:"
                    QQC2.TextField { id: storeField; Layout.preferredWidth: Kirigami.Units.gridUnit * 14 }
                    QQC2.Button {
                        icon.name: "document-open-folder"
                        text: "Choose a folder"
                        display: QQC2.AbstractButton.IconOnly
                        onClicked: { folderPicker.target = storeField; folderPicker.open() }
                    }
                }
                QQC2.TextField { id: storeUser; Kirigami.FormData.label: "Store login, user name or access key:" }
                Kirigami.PasswordField { id: storePass; Kirigami.FormData.label: "Store login, password or secret:" }
            }
        }
    }
    Kirigami.PromptDialog {
        id: codeDialog
        property var code: null
        property bool answered: false
        title: "Compare the second code"
        subtitle: "Does the device that approved the request show exactly this code?"
        standardButtons: Kirigami.Dialog.NoButton
        function reply(yes) {
            if (answered) return
            answered = true
            page.win().call("confirmSignin", { yes: yes }, function(r) {
                if (r.kind === "vault") page.win().opened(r)
                else page.win().toast("Sign-in aborted. If the codes differ, the file did not come from your device.")
            }, function(e) { page.win().message("Cannot join", e) })
        }
        onClosed: reply(false)
        customFooterActions: [
            Kirigami.Action { text: "No, abort"; icon.name: "dialog-cancel"; onTriggered: { codeDialog.reply(false); codeDialog.close() } },
            Kirigami.Action { text: "Yes, join"; icon.name: "dialog-ok"; onTriggered: { codeDialog.reply(true); codeDialog.close() } }
        ]
        CodeView { code: codeDialog.code }
    }

    ColumnLayout {
        spacing: Kirigami.Units.largeSpacing
        Kirigami.Heading { Layout.fillWidth: true; wrapMode: Text.Wrap; text: page.file ? "Finish on a device that is already a member" : "Waiting for approval…" }
        QQC2.Label {
            Layout.fillWidth: true
            wrapMode: Text.Wrap
            text: page.file
                ? "1. There, open Devices and choose “Scan a new device's QR code”. Hold this screen in front of its camera until it has read every part.\n2. After the master password it shows an answer: choose “Scan the answer” here and hold it in front of this computer's camera."
                : "On a device that is already a member, open Devices and approve this request after checking that it shows exactly this code."
        }
        QrView { Layout.alignment: Qt.AlignHCenter; visible: page.file; frames: page.joining.frames || [] }
        QQC2.Button {
            Layout.alignment: Qt.AlignHCenter
            visible: page.file
            text: "Scan the answer…"
            icon.name: "camera-photo"
            highlighted: true
            onClicked: page.scanAnswer()
        }
        Kirigami.Heading { level: 4; visible: page.file; text: "Without a camera on one of the devices" }
        QQC2.Label {
            Layout.fillWidth: true
            wrapMode: Text.Wrap
            visible: page.file
            text: "Save the request file and bring it to the other device. There, open Devices, choose “Approve a request file” and select it; it writes rootvault-signin.txt. Bring that file back and open it here. Both devices show a code for the request: it must be the same."
        }
        RowLayout {
            Layout.alignment: Qt.AlignHCenter
            visible: page.file
            QQC2.Button { text: "Save the request file…"; icon.name: "document-save"; onClicked: requestSave.open() }
            QQC2.Button { text: "Open sign-in file…"; icon.name: "document-open"; onClicked: signinOpen.open() }
        }
        Kirigami.Heading { level: 4; text: page.file ? "Code for the request file" : "This device's code:"; visible: page.joining.code !== null && page.joining.code !== undefined }
        CodeView { Layout.alignment: Qt.AlignHCenter; code: page.joining.code || null }
        Kirigami.InlineMessage {
            Layout.fillWidth: true
            type: Kirigami.MessageType.Warning
            text: page.problem
            visible: text !== ""
        }
        QQC2.Label {
            Layout.fillWidth: true
            wrapMode: Text.Wrap
            visible: !page.file
            opacity: 0.7
            text: "The request stays when you go back: open the vault again to keep waiting."
        }
    }
}
