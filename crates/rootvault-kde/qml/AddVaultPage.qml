import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Dialogs
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import io.github.rootvaultapp.Rootvault

// The setup wizard (`setup`) or the "add a vault" page (`back` returns to the picker).
ReadablePage {
    id: page
    // Room for the labels beside the fields.
    maxContentWidth: Kirigami.Units.gridUnit * 44
    property bool setup: false
    property bool back: false
    // A join needs the master password (it depends on the unlock choice made at setup).
    property bool linkPending: false
    property bool busy: false
    // What the folder in the store field holds ("inspectStore"), for the text it was found for.
    property var found: null
    readonly property bool keepOnLock: setup

    title: setup ? "Set up Rootvault" : "Add a vault"

    readonly property int action: actionBox.currentIndex
    readonly property var foundNow: found && found.store === storeField.text.trim() && action <= 1 ? found : null
    // The vault of the picked folder is already on this device: the form only opens it.
    readonly property bool held: foundNow !== null && (foundNow.kind === "held" || foundNow.kind === "copy")
    readonly property bool useMaster: setup && unlockBox.currentIndex === 0
    readonly property bool tpm: tpmSwitch.visible && tpmSwitch.checked
    readonly property bool stored: action !== 2 && action !== 3
    readonly property var login: !stored ? null : storeLogin(storeField.text.trim())
    readonly property bool needsMaster: (action === 0 || useMaster || linkPending || action === 4) && !held

    function storeLogin(t) {
        const l = Controller.storeLoginLabels(t)
        return l === "" ? null : l.split("\t")
    }

    function validate() {
        if (deviceField.visible && deviceField.text.trim() === "")
            return "Enter a name for this device."
        if (stored && storeField.text.trim() === "")
            return "Enter the vault folder or address."
        if (login && (userField.text.trim() === "" || storeSecretField.text === ""))
            return "Enter the login for the vault store."
        if (nameField.visible && nameField.text.trim() === "")
            return "Enter a vault name."
        if (needsMaster && master.text === "")
            return "Enter the master password."
        if (action === 0 && master.text !== master2.text)
            return "The master passwords differ."
        if (setup && unlockBox.currentIndex === 1 && secret.text === "")
            return "Enter the unlock passphrase."
        if (setup && unlockBox.currentIndex === 1 && secret.text !== secret2.text)
            return "The unlock passphrases differ."
        return ""
    }

    function clearSecrets() {
        for (const f of [master, master2, secret, secret2, storeSecretField])
            f.text = ""
    }

    function submit() {
        if (busy)
            return
        const e = validate()
        if (e !== "") {
            error.text = e
            error.visible = true
            return
        }
        busy = true
        error.visible = false
        const wasSetup = setup
        const args = {
            setup: setup, action: action,
            store: storeField.text, storeUser: login ? userField.text : "", storeSecret: login ? storeSecretField.text : "",
            name: nameField.text, device: deviceField.text,
            master: needsMaster ? master.text : "", useMaster: unlockBox.currentIndex === 0,
            secret: secret.text, tpm: tpm,
        }
        applicationWindow().call("addVault", args, function(o) {
            busy = false
            if (o.kind === "error") {
                // The keystore exists now; what is left is adding the vault.
                setup = false
                linkPending = wasSetup && args.useMaster
                error.text = o.error
                error.visible = true
                return
            }
            if (o.kind === "paper") {
                // The password was typed here already: offer it as the current one.
                applicationWindow().showPage("PaperRestorePage.qml", { device: args.device, password: args.master })
                return
            }
            if (o.kind !== "copy")
                clearSecrets()
            applicationWindow().opened(o)
        }, function(msg) {
            busy = false
            error.text = msg
            error.visible = true
        })
    }

    // Look at a local folder a moment after it changed (a remote store needs its login and
    // the network, so it is looked at on submit) and pick the action that fits.
    Timer {
        id: inspectTimer
        interval: 350
        onTriggered: {
            const t = storeField.text.trim()
            if (page.action > 1 || t === "" || t.indexOf("://") >= 0 || (page.found && page.found.store === t))
                return
            applicationWindow().call("inspectStore", { store: t }, function(f) {
                if (f.store !== storeField.text.trim())
                    return
                page.found = f
                if (f.kind === "empty" && actionBox.currentIndex === 1)
                    actionBox.currentIndex = 0
                else if (f.kind === "joinable" && actionBox.currentIndex === 0)
                    actionBox.currentIndex = 1
            })
        }
    }

    Connections {
        target: Controller
        function onLocked() { page.busy = false }
    }

    Component.onCompleted: {
        inspectTimer.start()
        if (!setup)
            applicationWindow().call("joinNeedsMaster", {}, function(p) { page.linkPending = p })
    }
    Component.onDestruction: clearSecrets()

    actions: [
        Kirigami.Action {
            text: "Back to the vaults"
            icon.name: "go-previous"
            visible: page.back
            onTriggered: applicationWindow().showPicker()
        }
    ]

    FolderDialog {
        id: folderDialog
        title: "Vault folder"
        onAccepted: storeField.text = decodeURIComponent(selectedFolder.toString().replace(/^file:\/\//, ""))
    }

    ColumnLayout {
        spacing: Kirigami.Units.largeSpacing

        QQC2.Label {
            Layout.fillWidth: true
            Layout.maximumWidth: Kirigami.Units.gridUnit * 36
            Layout.alignment: Qt.AlignHCenter
            wrapMode: Text.Wrap
            text: (page.setup ? "Welcome to Rootvault. Create a vault, join one you already use on another device, or restore one from a paper backup."
                              : "Create another vault, join one you use on another device, or restore one from a paper backup.")
                  + (page.setup && applicationWindow().startInfo.intro ? "\n\n" + applicationWindow().startInfo.intro : "")
        }

        Kirigami.FormLayout {
            Layout.fillWidth: true

            Kirigami.Separator { Kirigami.FormData.isSection: true; Kirigami.FormData.label: "Vault" }
            QQC2.ComboBox {
                id: actionBox
                Kirigami.FormData.label: "Action:"
                visible: !page.held
                model: page.setup ? ["Create a new vault", "Join through a shared folder", "Join with QR codes or a file", "Restore from a paper backup"]
                                  : ["Create a new vault", "Join through a shared folder", "Join with QR codes or a file", "Restore from a paper backup", "Return from Travel Mode"]
                onCurrentIndexChanged: inspectTimer.restart()
            }
            RowLayout {
                Kirigami.FormData.label: page.action === 0 && !page.held ? "New vault folder or address (empty):" : "Vault folder or address:"
                visible: page.stored
                QQC2.TextField {
                    id: storeField
                    Layout.minimumWidth: Kirigami.Units.gridUnit * 16
                    text: "~/Sync/rootvault"
                    onTextChanged: inspectTimer.restart()
                }
                QQC2.Button {
                    icon.name: "folder-open"
                    display: QQC2.AbstractButton.IconOnly
                    text: "Choose a folder"
                    QQC2.ToolTip.text: text
                    QQC2.ToolTip.visible: hovered
                    onClicked: folderDialog.open()
                }
            }
            QQC2.TextField {
                id: userField
                visible: page.login !== null
                Kirigami.FormData.label: (page.login ? page.login[0] : "") + ":"
            }
            Kirigami.PasswordField {
                id: storeSecretField
                visible: page.login !== null
                Kirigami.FormData.label: (page.login ? page.login[1] : "") + ":"
            }
            QQC2.TextField {
                id: nameField
                Kirigami.FormData.label: "Vault name:"
                visible: page.action === 0 && !page.held
                text: "Personal"
            }
            QQC2.TextField {
                id: deviceField
                Kirigami.FormData.label: "This device's name:"
                visible: page.action !== 4 && !page.held
                text: applicationWindow().startInfo.hostname || ""
            }
            QQC2.Label {
                Layout.maximumWidth: Kirigami.Units.gridUnit * 24
                wrapMode: Text.Wrap
                opacity: 0.7
                visible: page.stored
                text: "A folder (also one a sync tool keeps up to date), or an address: https://… for WebDAV such as Nextcloud (use an app password), s3://bucket/… for S3, sftp://host/path for SFTP with your SSH keys."
            }

            Kirigami.Separator { Kirigami.FormData.isSection: true; Kirigami.FormData.label: "Master password"; visible: page.needsMaster }
            QQC2.Label {
                visible: page.needsMaster
                Layout.maximumWidth: Kirigami.Units.gridUnit * 24
                wrapMode: Text.Wrap
                opacity: 0.7
                text: page.action === 0 ? "Every device of this vault uses it to approve new devices. It cannot be recovered."
                    : page.action === 3 ? "The vault's current master password. It becomes this device's unlock secret. If it is lost, choose a separate passphrase below."
                    : page.action === 4 ? "The master password of the vault this device left for Travel Mode. It opens the hidden sign-in."
                    : "The master password of the vault you join. It becomes this device's unlock secret."
            }
            Kirigami.PasswordField {
                id: master
                visible: page.needsMaster
                Kirigami.FormData.label: page.action === 0 ? "Master password (new):" : "Master password of the vault:"
                onAccepted: page.submit()
            }
            Kirigami.PasswordField {
                id: master2
                visible: page.needsMaster && page.action === 0
                Kirigami.FormData.label: "Repeat master password:"
                onAccepted: page.submit()
            }

            Kirigami.Separator { Kirigami.FormData.isSection: true; Kirigami.FormData.label: "Unlocking this device"; visible: page.setup }
            QQC2.Label {
                visible: page.setup
                Layout.maximumWidth: Kirigami.Units.gridUnit * 24
                wrapMode: Text.Wrap
                opacity: 0.7
                text: "With the master password there is one secret to remember. A separate passphrase keeps the master password off this device: someone who learns the unlock secret here cannot approve new devices."
            }
            QQC2.ComboBox {
                id: unlockBox
                visible: page.setup
                Kirigami.FormData.label: "Unlock this device with:"
                model: ["The master password", "A separate passphrase"]
            }
            Kirigami.PasswordField {
                id: secret
                visible: page.setup && !page.useMaster
                Kirigami.FormData.label: (page.tpm ? "TPM PIN" : "Unlock passphrase") + ":"
                onAccepted: page.submit()
            }
            Kirigami.PasswordField {
                id: secret2
                visible: page.setup && !page.useMaster
                Kirigami.FormData.label: (page.tpm ? "Repeat PIN" : "Repeat passphrase") + ":"
                onAccepted: page.submit()
            }
            QQC2.Switch {
                id: tpmSwitch
                visible: page.setup && applicationWindow().startInfo.tpmReady === true
                checked: true
                text: "Bind the keystore to the TPM"
            }
        }

        Kirigami.InlineMessage {
            Layout.fillWidth: true
            visible: page.foundNow !== null && page.foundNow.hint !== ""
            type: page.foundNow && page.foundNow.warning ? Kirigami.MessageType.Warning : Kirigami.MessageType.Information
            text: page.foundNow ? page.foundNow.hint : ""
        }
        Kirigami.InlineMessage {
            id: error
            Layout.fillWidth: true
            type: Kirigami.MessageType.Error
            visible: false
        }
        RowLayout {
            Layout.alignment: Qt.AlignHCenter
            QQC2.BusyIndicator { running: page.busy; visible: page.busy }
            QQC2.Button {
                highlighted: true
                enabled: !page.busy
                text: page.foundNow && page.foundNow.kind === "copy" ? "Continue"
                    : page.held ? "Open vault"
                    : page.action === 0 ? "Create vault"
                    : page.action === 3 ? "Continue"
                    : page.action === 4 ? "Reconnect"
                    : "Join vault"
                onClicked: page.submit()
            }
        }
    }
}
