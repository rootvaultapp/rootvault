import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import io.github.rootvaultapp.Rootvault

Kirigami.ApplicationWindow {
    id: root
    title: "Rootvault"
    width: Kirigami.Units.gridUnit * 50
    height: Kirigami.Units.gridUnit * 34
    minimumWidth: Kirigami.Units.gridUnit * 20
    minimumHeight: Kirigami.Units.gridUnit * 20

    // What the first screen showed ("start" operation); refreshed after a lock.
    property var startInfo: ({})
    property var pending: ({})
    property bool quitting: false

    // Closing the window locks. With the tray icon on, Rootvault keeps running there.
    function rememberSize() {
        if (visibility === Window.Windowed)
            Controller.rememberSize(width, height)
    }

    onClosing: (close) => {
        rememberSize()
        if (quitting)
            return
        if (Controller.windowClosing()) {
            close.accepted = false
            hide()
        }
    }

    // Run a worker operation. `done(data)` gets the answer; `failed(message)` an error
    // (default: a passive notification).
    function call(op, args, done, failed) {
        const id = Controller.request(op, JSON.stringify(args || {}))
        pending[id] = { done: done, failed: failed }
        return id
    }

    // The tag palette (model::TAG_COLORS) in Breeze colors.
    readonly property var tagColors: ({ gray: "#7f8c8d", red: "#da4453", orange: "#f67400", yellow: "#fdbc4b", green: "#27ae60",
                                        teal: "#16a085", blue: "#3daee9", purple: "#9b59b6", pink: "#e93a9a" })
    readonly property var tagColorNames: ["gray", "red", "orange", "yellow", "green", "teal", "blue", "purple", "pink"]
    function tagColor(name) {
        return tagColors[name] || name || tagColors.gray
    }

    // Dates in the format of the region, which Qt knows; rootvault_desktop::dates does the rest.
    readonly property var dateSample: {
        const at = new Date(1999, 10, 22, 21, 5)
        return { date: at.toLocaleDateString(Qt.locale(), Locale.ShortFormat), time: at.toLocaleTimeString(Qt.locale(), Locale.ShortFormat) }
    }
    readonly property string dateHint: dates("hint", "")
    function dates(what, value) {
        return JSON.parse(Controller.query("date", JSON.stringify({ sample: dateSample, what: what, value: value })))
    }
    // A stored value (YYYY-MM-DD) as the user reads it.
    function showDate(value) { return dates("show", value) }
    // The stored form of a typed date, or "".
    function parseDate(text) { return dates("parse", text) }
    // Text in a date field that is no date.
    function isOddDate(text) { return dates("odd", text) !== "" }
    // A text of the core with stored dates in it.
    function datesIn(text) { return dates("text", text) }
    // A time stamp (milliseconds) in local time.
    function moment(ms) { return dates("moment", Qt.formatDateTime(new Date(ms), "yyyy-MM-dd hh:mm")) }

    function toast(text) {
        showPassiveNotification(text, "long")
    }

    // A message box with an OK button.
    function message(title, text) {
        messageDialog.title = title
        messageDialog.subtitle = text
        messageDialog.open()
    }

    // A yes/no question. `answer(yes)` is called once.
    function confirm(title, text, action, destructive, answer) {
        confirmDialog.title = title
        confirmDialog.subtitle = text
        confirmDialog.actionText = action
        confirmDialog.destructive = destructive
        confirmDialog.answer = answer
        confirmDialog.answered = false
        confirmDialog.open()
    }

    function showPage(file, props) {
        pageStack.clear()
        pageStack.push(Qt.resolvedUrl(file), props || {})
    }

    function start() {
        call("start", {}, function(info) {
            startInfo = info
            if (info.setUp) {
                showPage("UnlockPage.qml")
            } else {
                showPage("AddVaultPage.qml", { setup: true })
                if (info.offer)
                    offer(info.offer)
            }
        })
    }

    // A one-time TPM offer: `group` (run the group command), `bind`, or a plain message.
    function offer(o) {
        if (o.kind === "message") {
            message(o.title, o.text)
        } else if (o.kind === "group") {
            confirm(o.title, o.text, o.action, false, function(yes) {
                call("groupOfferAnswer", { cmd: o.cmd, yes: yes }, function(msg) { toast(msg) })
            })
        } else if (o.kind === "bind") {
            confirm(o.title, o.text, o.action, false, function(yes) {
                call("tpmBind", { yes: yes }, function(msg) { toast(msg) })
            })
        }
    }

    // After unlocking: open the only or the last vault (`start`), offer to add one, or show
    // the picker.
    function route(vaults, start) {
        if (start)
            openVault(start)
        else if (vaults.length === 0)
            showPage("AddVaultPage.qml", { setup: false })
        else
            showPage("VaultsPage.qml", { vaults: vaults })
    }

    function showPicker() {
        call("vaults", {}, function(v) { showPage("VaultsPage.qml", { vaults: v }) })
    }

    function openVault(id) {
        call("openVault", { id: id }, opened)
    }

    // What opening or adding a vault led to.
    function opened(o) {
        if (o.kind === "vault") {
            showPage("VaultPage.qml")
            if (o.msg)
                toast(o.msg)
            // Rootvault locked over an unfinished paper backup: its key once more.
            const unfinished = JSON.parse(Controller.query("paperReminder", "{}"))
            if (unfinished !== "")
                confirm("Finish your paper backup", unfinished, "I wrote it down", false, function(yes) {
                    if (yes)
                        Controller.query("paperReminder", JSON.stringify({ done: true }))
                })
            if (o.created)
                confirm("Print a paper backup?",
                    "If you lose all devices of this vault, only a paper backup gets you back in. It takes a printer and a pen. You can also do it later under Devices.",
                    "Make a paper backup…", false, function(yes) {
                        if (yes)
                            pageStack.layers.push(Qt.resolvedUrl("PaperPage.qml"))
                    })
        } else if (o.kind === "joining") {
            showPage("JoiningPage.qml", { joining: o })
        } else if (o.kind === "copy") {
            copyDialog.info = o
            copyDialog.open()
        }
        if (o.notice)
            message(o.notice.title, o.notice.text)
    }

    Connections {
        target: Controller
        function onReplied(id, ok, json) {
            const p = root.pending[id]
            delete root.pending[id]
            if (!p)
                return
            const data = JSON.parse(json)
            if (ok) {
                if (p.done)
                    p.done(data)
            } else if (p.failed) {
                p.failed(data)
            } else {
                root.toast(data)
            }
        }
        function onNotice(text) {
            root.toast(text)
        }
        function onLocked(reason) {
            root.pending = {}
            pairingDialog.close()
            secretsDialog.close()
            scanDialog.close()
            // Nothing of the vault stays on screen: tool pages and dialogs go.
            while (pageStack.layers.depth > 1)
                pageStack.layers.pop()
            if (reason !== "")
                root.toast(reason)
            // The setup form holds nothing secret from the keystore yet: keep what was typed.
            if (pageStack.currentItem && pageStack.currentItem.keepOnLock)
                return
            root.start()
        }
        function onActivateRequested() {
            root.show()
            root.raise()
            root.requestActivate()
        }
        function onQuitRequested() {
            if (root.visible)
                root.rememberSize()
            root.quitting = true
            Qt.quit()
        }
        function onPairingRequested(question, code) {
            pairingDialog.subtitle = question
            pairingDialog.code = JSON.parse(code)
            pairingDialog.answered = false
            pairingDialog.open()
        }
    }

    Component.onCompleted: {
        const s = JSON.parse(Controller.settings || "{}")
        if (s.width > 0 && s.height > 0) {
            width = s.width
            height = s.height
        }
        start()
        if (!Controller.hardened)
            toast("Could not turn off core dumps; a crash could write secrets to disk.")
    }

    Kirigami.PromptDialog {
        id: messageDialog
        preferredWidth: Kirigami.Units.gridUnit * 28
        standardButtons: Kirigami.Dialog.Ok
    }

    Kirigami.PromptDialog {
        id: confirmDialog
        preferredWidth: Kirigami.Units.gridUnit * 28
        property string actionText: ""
        property bool destructive: false
        property var answer: null
        property bool answered: false
        function reply(yes) {
            if (answered)
                return
            answered = true
            if (answer)
                answer(yes)
        }
        standardButtons: Kirigami.Dialog.Cancel
        customFooterActions: [
            Kirigami.Action {
                text: confirmDialog.actionText
                icon.name: confirmDialog.destructive ? "edit-delete" : "dialog-ok"
                onTriggered: {
                    confirmDialog.reply(true)
                    confirmDialog.close()
                }
            }
        ]
        onRejected: reply(false)
        onClosed: reply(false)
    }

    // The picked folder is another copy of a vault this device holds.
    Kirigami.PromptDialog {
        id: copyDialog
        preferredWidth: Kirigami.Units.gridUnit * 28
        property var info: ({})
        title: info.heading || ""
        subtitle: info.text || ""
        standardButtons: Kirigami.Dialog.Cancel
        customFooterActions: [
            Kirigami.Action {
                text: copyDialog.info.joining ? "Show the waiting request" : "Keep using the old location"
                onTriggered: {
                    copyDialog.close()
                    root.call("chooseCopy", { answer: "keep" }, root.opened, function(e) { root.message("Cannot open the vault", e) })
                }
            },
            Kirigami.Action {
                text: "Use this folder from now on"
                visible: !copyDialog.info.joining
                onTriggered: {
                    copyDialog.close()
                    root.call("chooseCopy", { answer: "use" }, root.opened, function(e) { root.message("Cannot open the vault", e) })
                }
            }
        ]
    }

    // Escape leaves a page shown above the vault (generator, editor, tools); the page
    // may refuse through backRequested (the editor asks before discarding changes).
    function closeLayer() {
        if (pageStack.layers.depth <= 1)
            return
        const e = { accepted: false }
        const top = pageStack.layers.currentItem
        if (top && top.backRequested)
            top.backRequested(e)
        if (!e.accepted)
            pageStack.layers.pop()
    }
    Shortcut {
        sequences: [StandardKey.Cancel]
        enabled: root.pageStack.layers.depth > 1
        onActivated: root.closeLayer()
    }

    // A browser asks to fill and save logins: the user compares the code.
    Kirigami.PromptDialog {
        id: pairingDialog
        preferredWidth: Kirigami.Units.gridUnit * 28
        property var code: null
        property bool answered: false
        function reply(allow) {
            if (answered) return
            answered = true
            Controller.answerPairing(allow)
        }
        title: "Allow a browser?"
        standardButtons: Kirigami.Dialog.NoButton
        customFooterActions: [
            Kirigami.Action {
                text: "Deny"
                icon.name: "dialog-cancel"
                onTriggered: {
                    pairingDialog.reply(false)
                    pairingDialog.close()
                }
            },
            Kirigami.Action {
                text: "Allow"
                icon.name: "dialog-ok"
                onTriggered: {
                    pairingDialog.reply(true)
                    pairingDialog.close()
                }
            }
        ]
        onClosed: reply(false)
        CodeView {
            code: pairingDialog.code
        }
    }

    // Ask for one or more secrets (master password, new passphrase …). `submit(values,
    // dialog)` runs the operation and calls `dialog.finish()` or `dialog.fail(message)`;
    // the fields are cleared either way when the dialog closes.
    function askSecrets(title, intro, labels, action, destructive, submit) {
        secretsDialog.title = title
        secretsDialog.intro = intro
        secretsDialog.labels = labels
        secretsDialog.actionText = action
        secretsDialog.destructive = destructive
        secretsDialog.submit = submit
        secretsDialog.error = ""
        secretsDialog.busy = false
        secretsDialog.open()
    }

    Kirigami.Dialog {
        id: secretsDialog
        property string intro: ""
        property var labels: []
        property string actionText: ""
        property bool destructive: false
        property var submit: null
        property string error: ""
        property bool busy: false
        preferredWidth: Kirigami.Units.gridUnit * 26
        standardButtons: Kirigami.Dialog.Cancel

        function values() {
            const v = []
            for (let i = 0; i < fieldsRepeater.count; i++)
                v.push(fieldsRepeater.itemAt(i).text)
            return v
        }
        function go() {
            if (busy || !submit) return
            busy = true
            error = ""
            submit(values(), secretsDialog)
        }
        function finish() {
            busy = false
            close()
        }
        function fail(message) {
            busy = false
            error = message
        }
        onOpened: if (fieldsRepeater.count > 0) fieldsRepeater.itemAt(0).forceActiveFocus()
        onClosed: {
            for (let i = 0; i < fieldsRepeater.count; i++)
                fieldsRepeater.itemAt(i).text = ""
            submit = null
        }

        customFooterActions: [
            Kirigami.Action {
                text: secretsDialog.actionText
                icon.name: secretsDialog.destructive ? "edit-delete" : "dialog-ok"
                enabled: !secretsDialog.busy
                onTriggered: secretsDialog.go()
            }
        ]

        ColumnLayout {
            spacing: Kirigami.Units.largeSpacing
            QQC2.Label {
                Layout.fillWidth: true
                wrapMode: Text.Wrap
                text: secretsDialog.intro
                visible: text !== ""
            }
            Kirigami.FormLayout {
                Layout.fillWidth: true
                Repeater {
                    id: fieldsRepeater
                    model: secretsDialog.labels
                    Kirigami.PasswordField {
                        required property string modelData
                        Kirigami.FormData.label: modelData + ":"
                        onAccepted: secretsDialog.go()
                    }
                }
            }
            Kirigami.InlineMessage {
                Layout.fillWidth: true
                type: Kirigami.MessageType.Error
                text: secretsDialog.error
                visible: text !== ""
            }
            QQC2.BusyIndicator {
                Layout.alignment: Qt.AlignHCenter
                visible: secretsDialog.busy
                running: visible
            }
        }
    }

    ScanDialog { id: scanDialog }
    function scan(purpose, title, intro, done) {
        scanDialog.scan(purpose, title, intro, done)
    }
}
