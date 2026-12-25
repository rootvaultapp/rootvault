import QtCore
import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Dialogs
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import io.github.rootvaultapp.Rootvault

// Devices of the vault: requests waiting for approval, members, adding a device with QR
// codes or a file, and the membership history.
ReadablePage {
    id: page
    title: "Devices"
    property var info: ({ requests: [], members: [], chain: [], readOnly: true })

    function win() { return applicationWindow() }
    function load() { info = JSON.parse(Controller.query("devices", "{}")) || info }
    Component.onCompleted: load()
    Connections {
        target: Controller
        function onRevisionChanged() { page.load() }
    }
    function time(ms) { return Qt.formatDateTime(new Date(ms), "yyyy-MM-dd hh:mm") }

    // The master password, then `op` with `args` plus the password.
    function withMaster(title, intro, action, destructive, op, args, done) {
        win().askSecrets(title, intro, ["Master password"], action, destructive, function(v, d) {
            page.win().call(op, Object.assign({ password: v[0] }, args), function(r) {
                d.finish()
                if (done) done(r)
            }, function(e) { d.fail(e) })
        })
    }

    function approveScanned(req) {
        withMaster("Approve “" + req.name + "”", "The device gets access to everything in this vault.", "Approve", false, "approveRequestQr", {}, function(r) {
            answerDialog.name = req.name
            answerDialog.frames = r.frames
            answerDialog.open()
        })
    }

    function approveFile(req) {
        compareDialog.req = req
        compareDialog.open()
    }

    actions: [
        Kirigami.Action {
            text: "Scan a new device's QR code…"
            icon.name: "camera-photo"
            visible: !page.info.readOnly
            onTriggered: page.win().scan("request", "Scan the new device's code",
                "On the new device choose “Join with QR codes or a file”. Hold its screen in front of this computer's camera until every part is read.",
                function(ok, r) {
                    if (ok) page.approveScanned(r)
                    else page.win().message("Cannot use this code", r)
                })
        },
        Kirigami.Action {
            text: "Approve a request file…"
            icon.name: "document-open"
            visible: !page.info.readOnly
            onTriggered: requestDialog.open()
        }
    ]

    FileDialog {
        id: requestDialog
        title: "Open the request file"
        fileMode: FileDialog.OpenFile
        onAccepted: page.win().call("inspectRequest", { path: selectedFile.toString() }, function(r) { page.approveFile(r) },
            function(e) { page.win().message("Cannot use the request file", e) })
    }
    FileDialog {
        id: signinDialog
        title: "Save the sign-in file"
        fileMode: FileDialog.SaveFile
        currentFolder: StandardPaths.writableLocation(StandardPaths.HomeLocation)
        selectedFile: currentFolder + "/rootvault-signin.txt"
        onAccepted: page.win().call("saveSignin", { path: selectedFile.toString() }, function() { secondDialog.open() },
            function(e) {
                page.win().message("Cannot write the file", e)
            })
        onRejected: page.win().confirm("Give up the sign-in file?",
            "The device was added to the vault, but it cannot finish without this file. If you give up, revoke the device and start again.",
            "Give up", true, function(yes) { if (!yes) signinDialog.open() })
    }

    // Does the new device show this code? Then the master password.
    Kirigami.PromptDialog {
        id: compareDialog
        property var req: ({})
        title: "Approve “" + (req.name || "") + "”?"
        subtitle: "Does the new device show exactly this code? If not, the file did not come from it."
        standardButtons: Kirigami.Dialog.No
        customFooterActions: [
            Kirigami.Action {
                text: "Yes, continue"
                icon.name: "dialog-ok"
                onTriggered: {
                    compareDialog.close()
                    page.withMaster("Approve “" + compareDialog.req.name + "”", "The device gets access to everything in this vault.", "Approve", false,
                        "approveRequestFile", {}, function(r) {
                            secondDialog.code = r.second
                            signinDialog.open()
                        })
                }
            }
        ]
        CodeView { code: compareDialog.req.code || null }
    }
    Kirigami.PromptDialog {
        id: secondDialog
        property var code: null
        title: "Take the sign-in file to the new device"
        subtitle: "After opening the file, the new device shows a second code. It must be exactly this one:"
        standardButtons: Kirigami.Dialog.Ok
        CodeView { code: secondDialog.code }
    }
    Kirigami.Dialog {
        id: answerDialog
        property string name: ""
        property var frames: []
        title: "Answer for the new device"
        standardButtons: Kirigami.Dialog.Ok
        preferredWidth: Kirigami.Units.gridUnit * 26
        onClosed: frames = []
        ColumnLayout {
            spacing: Kirigami.Units.largeSpacing
            QQC2.Label {
                Layout.fillWidth: true
                wrapMode: Text.Wrap
                text: "“" + answerDialog.name + "” is a member now. On it, choose “Scan the answer” and hold it in front of this code until it has read every part."
            }
            QrView { Layout.alignment: Qt.AlignHCenter; frames: answerDialog.frames }
            QQC2.Label {
                Layout.fillWidth: true
                wrapMode: Text.Wrap
                opacity: 0.7
                text: "The code holds the login of the vault's storage: show it only to the new device. Without it the device cannot finish; if you close this too early, revoke the device and start again."
            }
        }
    }

    ColumnLayout {
        spacing: Kirigami.Units.largeSpacing

        Kirigami.ListSectionHeader { Layout.fillWidth: true; text: "Waiting for approval"; visible: page.info.requests.length > 0 || page.info.requestsError || !page.info.readOnly }
        Kirigami.InlineMessage {
            Layout.fillWidth: true
            type: Kirigami.MessageType.Error
            text: page.info.requestsError || ""
            visible: text !== ""
        }
        QQC2.Label {
            Layout.fillWidth: true
            wrapMode: Text.Wrap
            opacity: 0.7
            visible: !page.info.requestsError && !page.info.readOnly
            text: page.info.requests.length > 0
                ? "Approve a device only if it shows exactly the same code. A different code means someone else made the request."
                : "No device is waiting. Requests are read from " + page.info.store + "; a new device has to join through this same folder or address, not through a copy of it."
        }
        Repeater {
            model: page.info.requests
            Kirigami.AbstractCard {
                id: req
                required property var modelData
                Layout.fillWidth: true
                contentItem: ColumnLayout {
                    spacing: Kirigami.Units.largeSpacing
                    Kirigami.Heading { level: 3; text: req.modelData.name; Layout.alignment: Qt.AlignHCenter; textFormat: Text.PlainText }
                    CodeView { Layout.alignment: Qt.AlignHCenter; code: req.modelData.code }
                    Kirigami.InlineMessage {
                        Layout.fillWidth: true
                        type: Kirigami.MessageType.Warning
                        visible: !req.modelData.current
                        text: "This request was made before the vault last changed. Start the join again on that device."
                    }
                    RowLayout {
                        Layout.alignment: Qt.AlignHCenter
                        QQC2.Button {
                            text: "Reject"
                            onClicked: page.win().confirm("Reject “" + req.modelData.name + "”?", "The request is deleted. The device can ask again.", "Reject", true, function(yes) {
                                if (yes) page.win().call("rejectRequest", { id: req.modelData.id })
                            })
                        }
                        QQC2.Button {
                            text: "Approve…"
                            highlighted: true
                            enabled: req.modelData.current && !page.info.readOnly
                            onClicked: page.withMaster("Approve “" + req.modelData.name + "”",
                                "The device gets access to everything in this vault. Enter the master password to approve it.",
                                "Approve", false, "approveRequest", { id: req.modelData.id }, function(msg) { page.win().toast(msg) })
                        }
                    }
                }
            }
        }

        Kirigami.ListSectionHeader { Layout.fillWidth: true; text: "Devices of this vault" }
        Repeater {
            model: page.info.members
            RowLayout {
                id: member
                required property var modelData
                readonly property var paper: modelData.paper
                Layout.fillWidth: true
                Kirigami.Icon {
                    visible: member.paper !== null
                    source: member.paper && member.paper.hints.length > 0 ? "dialog-warning" : "document-print"
                    implicitWidth: Kirigami.Units.iconSizes.smallMedium
                    implicitHeight: implicitWidth
                }
                ColumnLayout {
                    Layout.fillWidth: true
                    spacing: 0
                    QQC2.Label { Layout.fillWidth: true; wrapMode: Text.Wrap; text: member.modelData.name + (member.modelData.me ? " (this device)" : ""); textFormat: Text.PlainText }
                    QQC2.Label {
                        Layout.fillWidth: true
                        wrapMode: Text.Wrap
                        text: member.paper
                            ? ["Paper backup from " + page.time(member.modelData.added) + " by " + member.modelData.by + ", " + member.paper.summary].concat(member.paper.hints).join("\n")
                            : "Added " + page.time(member.modelData.added) + " by " + member.modelData.by
                        opacity: 0.7
                        font: Kirigami.Theme.smallFont
                        textFormat: Text.PlainText
                    }
                }
                QQC2.Button {
                    visible: !member.modelData.me && !page.info.readOnly
                    text: "Revoke…"
                    flat: true
                    onClicked: page.withMaster("Revoke “" + member.modelData.name + "”",
                        member.paper
                            ? "The sheet no longer opens the vault. Someone who already used it may still hold a copy of the entries: change the passwords if it was stolen."
                            : "The device loses access to everything saved from now on. It may still hold a copy of what it has seen: change the passwords it knew if it was lost or stolen.",
                        "Revoke", true, "revoke", { id: member.modelData.id }, function(msg) { page.win().toast(msg) })
                }
            }
        }

        Kirigami.ListSectionHeader { Layout.fillWidth: true; text: "Add a device with QR codes or a file"; visible: !page.info.readOnly }
        QQC2.Label {
            Layout.fillWidth: true
            wrapMode: Text.Wrap
            opacity: 0.7
            visible: !page.info.readOnly
            text: "For a device that does not use the vault folder yet. On it choose “Join with QR codes or a file”: scan the code it shows with this computer's camera (“Scan a new device's QR code” above), or bring its request file here and take the sign-in file back."
        }

        Kirigami.ListSectionHeader { Layout.fillWidth: true; text: "Paper backup"; visible: !page.info.readOnly }
        QQC2.Label {
            Layout.fillWidth: true
            wrapMode: Text.Wrap
            opacity: 0.7
            visible: !page.info.readOnly
            text: "If you lose all devices of this vault, only a paper backup gets you back in: a printed sheet that can add a new device."
        }
        QQC2.Button {
            Layout.alignment: Qt.AlignHCenter
            visible: !page.info.readOnly
            text: "Make a paper backup…"
            icon.name: "document-print"
            onClicked: page.win().pageStack.layers.push(Qt.resolvedUrl("PaperPage.qml"))
        }

        Kirigami.ListSectionHeader { Layout.fillWidth: true; text: "History" }
        QQC2.Label {
            Layout.fillWidth: true
            opacity: 0.7
            text: "Every change of the devices and the master password, newest first."
        }
        Repeater {
            model: page.info.chain
            ColumnLayout {
                id: block
                required property var modelData
                Layout.fillWidth: true
                spacing: 0
                QQC2.Label { text: block.modelData.title; textFormat: Text.PlainText }
                QQC2.Label {
                    text: (block.modelData.time ? page.time(block.modelData.time) + " · " : "") + block.modelData.note
                    opacity: 0.7
                    font: Kirigami.Theme.smallFont
                }
            }
        }
    }
}
