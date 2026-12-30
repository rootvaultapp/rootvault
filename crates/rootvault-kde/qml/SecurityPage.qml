import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import io.github.rootvaultapp.Rootvault

// Security settings: how this device unlocks, the TPM, the master password, alerts and
// Travel Mode.
ReadablePage {
    id: page
    title: "Security"
    property var info: null

    function win() { return applicationWindow() }
    function load() { win().call("securityInfo", {}, function(i) { page.info = i }) }
    Component.onCompleted: load()
    Connections {
        target: Controller
        function onRevisionChanged() { page.load() }
    }

    readonly property var steps: ({
        tpmOn: ["Bind to the TPM", "The unlock secret stays the same."],
        tpmOff: ["Release from the TPM", "The keystore is then protected by the unlock secret alone."],
        newUnlock: ["Separate unlock passphrase", "First enter what unlocks Rootvault now."],
        linkMaster: ["Unlock with the master password", "Rootvault on this device then unlocks with this vault's master password."],
        changeMaster: ["Change the master password", "First enter the current master password."],
    })

    // Ask for the current secret, then (for a new secret) for the new one twice.
    function run(action) {
        const asksMaster = action === "linkMaster" || action === "changeMaster"
        const takesNew = action === "newUnlock" || action === "changeMaster"
        const label = asksMaster ? "Master password" : info.unlockLabel
        win().askSecrets(steps[action][0], steps[action][1], [label], takesNew ? "Continue" : "Apply", false, function(v, d) {
            if (!takesNew) {
                page.apply(action, v[0], "", "", d)
                return
            }
            const current = v[0]
            page.win().call("securityCheck", { action: action, current: current }, function() {
                d.finish()
                Qt.callLater(function() { page.askNew(action, current) })
            }, function(e) { d.fail(e) })
        })
    }

    function askNew(action, current) {
        const master = action === "changeMaster"
        win().askSecrets(master ? "New master password" : "New unlock passphrase",
            master ? "Every device of this vault needs the new master password from now on. It cannot be recovered." : "It unlocks Rootvault on this device only.",
            master ? ["New master password", "Repeat the new master password"] : ["New unlock passphrase", "Repeat the passphrase"],
            "Change", false, function(v, d) { page.apply(action, current, v[0], v[1], d) })
    }

    function apply(action, current, next, repeat, d) {
        win().call("securityApply", { action: action, current: current, new: next, repeat: repeat }, function(msg) {
            d.finish()
            page.win().toast(msg)
        }, function(e) { d.fail(e) })
    }

    function travel() {
        let intro = "Travel Mode takes “" + info.name + "” off this device until you return. Its data, settings and store location are erased here; a hidden sign-in that only its master password opens stays. Other vaults stay. To come back: Add a vault → Return from Travel Mode.\n\nSome ideas for before the trip, all optional:"
        for (const l of info.checklist)
            intro += "\n• " + l
        intro += "\n\nThe unlock secret changes now. One you have never used for Rootvault protects best, because older copies of its data still open with the old one."
        win().askSecrets("Travel Mode", intro, ["Master password", "New unlock secret", "Repeat the new unlock secret"], "Take it off this device", true, function(v, d) {
            page.win().call("travel", { password: v[0], new: v[1], repeat: v[2] }, function(msg) {
                d.finish()
                page.win().pageStack.layers.pop()
                page.win().showPicker()
                page.win().toast(msg)
            }, function(e) { d.fail(e) })
        })
    }

    component Row: QQC2.ItemDelegate {
        id: r
        property string subtitle: ""
        Layout.fillWidth: true
        contentItem: RowLayout {
            ColumnLayout {
                Layout.fillWidth: true
                spacing: 0
                QQC2.Label { Layout.fillWidth: true; text: r.text; wrapMode: Text.Wrap }
                QQC2.Label { Layout.fillWidth: true; text: r.subtitle; visible: text !== ""; wrapMode: Text.Wrap; opacity: 0.7 }
            }
            Kirigami.Icon { source: "go-next"; visible: r.enabled && r.hoverEnabled; implicitWidth: Kirigami.Units.iconSizes.small; implicitHeight: implicitWidth }
        }
    }
    component Info: ColumnLayout {
        property string title: ""
        property string subtitle: ""
        Layout.fillWidth: true
        Layout.leftMargin: Kirigami.Units.largeSpacing
        spacing: 0
        QQC2.Label { Layout.fillWidth: true; text: parent.title; wrapMode: Text.Wrap }
        QQC2.Label { Layout.fillWidth: true; text: parent.subtitle; visible: text !== ""; wrapMode: Text.Wrap; opacity: 0.7 }
    }

    ColumnLayout {
        visible: page.info !== null
        spacing: Kirigami.Units.smallSpacing

        Kirigami.ListSectionHeader { Layout.fillWidth: true; text: "Unlocking this device" }
        QQC2.Label {
            Layout.fillWidth: true
            wrapMode: Text.Wrap
            opacity: 0.7
            text: "With the master password there is one secret to remember. A separate passphrase keeps the master password off this device's daily use: someone who learns it here can read the vault, but cannot approve new devices."
        }
        Info { title: "Rootvault unlocks with"; subtitle: page.info ? page.info.how : "" }
        Kirigami.InlineMessage {
            Layout.fillWidth: true
            type: Kirigami.MessageType.Warning
            visible: page.info && page.info.outdated
            text: "The master password changed on another device; this device still unlocks with the old one."
            actions: [ Kirigami.Action { text: "Use the new master password"; onTriggered: page.run("linkMaster") } ]
        }
        Row {
            visible: page.info && !page.info.outdated && !page.info.linkedHere && !page.info.readOnly
            text: "Unlock with this vault's master password…"
            onClicked: page.run("linkMaster")
        }
        Row {
            text: page.info && page.info.separate ? "Change the unlock passphrase…" : "Use a separate passphrase…"
            onClicked: page.run("newUnlock")
        }

        Kirigami.ListSectionHeader { Layout.fillWidth: true; text: "TPM" }
        QQC2.Label {
            Layout.fillWidth: true
            wrapMode: Text.Wrap
            opacity: 0.7
            text: "Bound to this device's TPM, the keystore file is useless on another machine and the TPM blocks repeated wrong guesses. If the TPM is cleared or the mainboard replaced, this device has to be paired again."
        }
        Info {
            readonly property var t: page.info ? page.info.tpm : ({})
            title: ({ bound: "The keystore is bound to the TPM", ready: "The keystore is not bound to the TPM", relogin: "Log out and back in",
                      noPermission: "This user may not use the TPM yet", notBuilt: "This build has no TPM support", absent: "No TPM found",
                      error: "The TPM cannot be used" })[t.state] || ""
            subtitle: t.state === "relogin" ? "You are in the group “" + t.group + "” now, but this session started before that."
                    : t.state === "noPermission" ? "Allow it by joining the group that owns the TPM device."
                    : t.state === "absent" ? "The keystore is protected by Argon2id over the unlock secret."
                    : t.state === "error" ? t.error : ""
        }
        Row {
            visible: page.info && page.info.tpm.state === "bound"
            text: "Release it from the TPM…"
            onClicked: page.run("tpmOff")
        }
        Row {
            visible: page.info && page.info.tpm.state === "ready"
            text: "Bind it to the TPM…"
            onClicked: page.run("tpmOn")
        }
        Row {
            visible: page.info && page.info.tpm.state === "noPermission" && page.info.tpm.cmd
            text: "Allow this user to use the TPM…"
            onClicked: page.win().call("groupOfferAnswer", { cmd: page.info.tpm.cmd, yes: true }, function(msg) { page.win().toast(msg); page.load() })
        }

        Kirigami.ListSectionHeader { Layout.fillWidth: true; text: "Vault" }
        Row {
            visible: page.info && !page.info.readOnly
            text: "Change the master password…"
            subtitle: "Changes it for every device of this vault."
            onClicked: page.run("changeMaster")
        }
        Row {
            text: "Security alerts"
            subtitle: page.info ? (page.info.alerts === 0 ? "None" : page.info.alerts + " to review") : ""
            onClicked: page.win().pageStack.layers.push(Qt.resolvedUrl("AlertsPage.qml"))
        }

        Kirigami.ListSectionHeader { Layout.fillWidth: true; text: "Travel Mode"; visible: page.info && !page.info.readOnly }
        QQC2.Label {
            Layout.fillWidth: true
            wrapMode: Text.Wrap
            opacity: 0.7
            visible: page.info && !page.info.readOnly
            text: "Before a trip, take this vault off the device; someone who makes you unlock it then finds only the vaults you keep here. Back home you reconnect with the master password, without pairing."
        }
        Row {
            visible: page.info && !page.info.readOnly
            text: "Take this vault off this device…"
            subtitle: "Also changes the unlock secret."
            onClicked: page.travel()
        }
    }
}
