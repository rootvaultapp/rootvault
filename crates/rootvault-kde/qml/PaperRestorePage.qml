import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Dialogs
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import io.github.rootvaultapp.Rootvault

// Get into a vault with a paper backup: read the sheet, unlock it, find the vault, then
// add this device or copy the entries. The worker keeps the sheet ("paperRestore").
ReadablePage {
    id: page
    maxContentWidth: Kirigami.Units.gridUnit * 40
    title: "Restore from a paper backup"
    property string device: ""
    // The last password entered, offered as the current master password.
    property string password: ""
    property bool busy: false
    // What to show: { kind: sheets | unlock | store | found, … }.
    property var now: ({ kind: "sheets", status: "" })
    readonly property bool copying: choice.currentIndex === 1

    function win() { return applicationWindow() }

    function show(next) {
        now = next
        busy = false
        error.text = next.kind === "store" ? next.error : ""
        if (next.kind === "sheets") {
            typed.text = ""
        } else if (next.kind === "unlock") {
            oldMaster.text = password
        } else if (next.kind === "store") {
            storeRow.place = next.hint
        } else {
            choice.currentIndex = next.problem !== "" ? 1 : 0
            deviceField.text = device
            current.text = password
            nameField.text = next.name
        }
        flickable.contentY = 0
        focusTimer.restart()
    }

    // After the scan dialog is gone, which gives the focus back on its own.
    Timer {
        id: focusTimer
        interval: 400
        onTriggered: {
            const f = page.now.kind === "unlock" ? (page.now.key ? keyField : oldMaster)
                : page.now.kind === "store" ? storeRow.first
                : page.now.kind === "found" ? (page.copying ? master : current) : typed
            if (!page.busy)
                f.forceActiveFocus()
        }
    }

    function go(step, args) {
        if (busy)
            return
        busy = true
        error.text = ""
        win().call("paperRestore", Object.assign({ step: step }, args || {}), show, fail)
    }

    function fail(e) {
        busy = false
        error.text = e
    }

    function unlock() {
        if (oldMaster.text !== "")
            password = oldMaster.text
        go("unlock", { key: keyField.text, password: oldMaster.text })
    }

    function finish() {
        if (busy)
            return
        if (copying && master.text !== master2.text) {
            fail("The master passwords differ.")
            return
        }
        busy = true
        error.text = ""
        const args = copying
            ? Object.assign({ copy: true, name: nameField.text, device: deviceField.text, password: master.text }, newStore.values())
            : { device: deviceField.text, password: current.text }
        win().call("paperFinish", args, function(o) { win().opened(o) }, fail)
    }

    Component.onCompleted: go("start")
    Component.onDestruction: {
        password = ""
        for (const f of [keyField, oldMaster, current, master, master2, typed])
            f.text = ""
    }

    actions: [
        Kirigami.Action {
            text: "Back to the vaults"
            icon.name: "go-previous"
            enabled: !page.busy
            onTriggered: page.win().call("paperRestore", { step: "start" }, function() {
                page.win().call("vaults", {}, function(v) {
                    if (v.length > 0)
                        page.win().showPage("VaultsPage.qml", { vaults: v })
                    else
                        page.win().showPage("AddVaultPage.qml", { setup: false })
                })
            })
        }
    ]

    FileDialog {
        id: openDialog
        title: "Open the paper backup"
        fileMode: FileDialog.OpenFiles
        nameFilters: ["Pictures and PDFs (*.png *.jpg *.jpeg *.webp *.pdf)", "All files (*)"]
        onAccepted: page.go("files", { paths: selectedFiles.map(function(f) { return f.toString() }) })
    }

    // Where a vault is: the address, and its login when it needs one.
    component StoreFields: Kirigami.FormLayout {
        id: fields
        property alias place: placeField.text
        readonly property Item first: placeField
        property string label: ""
        signal accepted()
        readonly property var login: {
            const l = Controller.storeLoginLabels(placeField.text.trim())
            return l === "" ? null : l.split("\t")
        }
        function values() {
            return { store: placeField.text.trim(), user: login ? userField.text.trim() : "", secret: login ? secretField.text : "" }
        }
        Component.onDestruction: secretField.text = ""

        FolderDialog {
            id: folderDialog
            title: "Vault folder"
            onAccepted: placeField.text = decodeURIComponent(selectedFolder.toString().replace(/^file:\/\//, ""))
        }
        RowLayout {
            Kirigami.FormData.label: fields.label
            QQC2.TextField {
                id: placeField
                Layout.minimumWidth: Kirigami.Units.gridUnit * 16
                onAccepted: fields.accepted()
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
            visible: fields.login !== null
            Kirigami.FormData.label: (fields.login ? fields.login[0] : "") + ":"
        }
        Kirigami.PasswordField {
            id: secretField
            visible: fields.login !== null
            Kirigami.FormData.label: (fields.login ? fields.login[1] : "") + ":"
            onAccepted: fields.accepted()
        }
    }

    component Hint: QQC2.Label {
        Layout.fillWidth: true
        wrapMode: Text.Wrap
        opacity: 0.7
    }

    ColumnLayout {
        spacing: Kirigami.Units.largeSpacing

        // ---- reading the sheet
        ColumnLayout {
            Layout.fillWidth: true
            spacing: Kirigami.Units.largeSpacing
            visible: page.now.kind === "sheets"
            enabled: !page.busy
            readonly property bool more: page.now.kind === "sheets" && page.now.status !== ""
            id: sheets

            Kirigami.Heading { Layout.fillWidth: true; level: 3; wrapMode: Text.Wrap; text: sheets.more ? page.now.status : "Read the sheet" }
            Hint { text: "Rootvault reads the QR code of the paper backup." }
            Flow {
                Layout.fillWidth: true
                spacing: Kirigami.Units.smallSpacing
                QQC2.Button {
                    text: "Scan with the camera…"
                    icon.name: "camera-photo"
                    highlighted: true
                    onClicked: page.win().scan("paper", "Scan the paper backup", "Hold the sheet in front of this computer's camera, flat and in good light.",
                        function(ok, r) { if (ok) page.go("scanned"); else page.fail(r) })
                }
                QQC2.Button {
                    text: "Open photos, scans or the PDF…"
                    icon.name: "document-open"
                    onClicked: openDialog.open()
                }
            }
            Kirigami.Heading { Layout.fillWidth: true; Layout.topMargin: Kirigami.Units.largeSpacing; level: 3; text: "Or type the code" }
            Hint {
                text: sheets.more ? "Lines 7 to 9 of the next sheet are enough."
                                  : "The lines under the QR code. Capitals and spaces do not matter, and mistakes show at once."
            }
            QQC2.TextArea {
                id: typed
                Layout.fillWidth: true
                Layout.minimumHeight: Kirigami.Units.gridUnit * 9
                font.family: "monospace"
                inputMethodHints: Qt.ImhNoPredictiveText | Qt.ImhSensitiveData
                Accessible.name: "Code from the sheet"
                readonly property var check: JSON.parse(Controller.query("paperTyping", JSON.stringify({ text: text })))
            }
            QQC2.Label {
                Layout.fillWidth: true
                wrapMode: Text.Wrap
                text: typed.check.text
                color: typed.check.ok ? Kirigami.Theme.textColor : Kirigami.Theme.negativeTextColor
            }
        }

        // ---- opening it
        ColumnLayout {
            Layout.fillWidth: true
            spacing: Kirigami.Units.largeSpacing
            visible: page.now.kind === "unlock"
            enabled: !page.busy
            Kirigami.Heading { level: 3; text: "Open the paper backup" }
            Hint {
                text: page.now.key && page.now.password ? "It asks for its handwritten key and for the master password from the day it was printed."
                    : page.now.key ? "It asks for its handwritten key."
                    : "It asks for the master password from the day it was printed."
            }
            Kirigami.FormLayout {
                Layout.fillWidth: true
                QQC2.TextField {
                    id: keyField
                    visible: page.now.key === true
                    Layout.minimumWidth: Kirigami.Units.gridUnit * 16
                    Kirigami.FormData.label: "Handwritten key:"
                    onAccepted: page.unlock()
                }
                Kirigami.PasswordField {
                    id: oldMaster
                    visible: page.now.password === true
                    Kirigami.FormData.label: "Master password from that day:"
                    onAccepted: page.unlock()
                }
            }
        }

        // ---- finding the vault
        ColumnLayout {
            Layout.fillWidth: true
            spacing: Kirigami.Units.largeSpacing
            visible: page.now.kind === "store"
            enabled: !page.busy
            Kirigami.Heading { level: 3; text: "Where is the vault?" }
            Hint { text: "The folder or address the vault's other devices use, or a copy of the vault folder." }
            StoreFields {
                id: storeRow
                Layout.fillWidth: true
                label: "Vault folder or address:"
                onAccepted: page.go("reach", values())
            }
        }

        // ---- joining or copying
        ColumnLayout {
            Layout.fillWidth: true
            spacing: Kirigami.Units.largeSpacing
            visible: page.now.kind === "found"
            enabled: !page.busy
            Kirigami.Heading { Layout.fillWidth: true; level: 3; elide: Text.ElideRight; text: "Vault found: " + (page.now.name || ""); textFormat: Text.PlainText }
            QQC2.Label {
                Layout.fillWidth: true
                wrapMode: Text.Wrap
                textFormat: Text.PlainText
                text: (page.now.items === 1 ? "1 entry" : (page.now.items || 0) + " entries") + " · " + applicationWindow().datesIn(page.now.lastChange || "")
            }
            Kirigami.InlineMessage {
                Layout.fillWidth: true
                visible: true
                type: page.now.problem ? Kirigami.MessageType.Warning : Kirigami.MessageType.Information
                text: page.now.problem || "If you know of newer changes, the store holds an old copy. Do not continue then."
            }
            Kirigami.FormLayout {
                id: foundForm
                Layout.fillWidth: true
                twinFormLayouts: newStore
                QQC2.ComboBox {
                    id: choice
                    Kirigami.FormData.label: "What to do:"
                    Layout.minimumWidth: Kirigami.Units.gridUnit * 14
                    model: ["Add this device to the vault", "Copy into a new vault"]
                }
                QQC2.TextField {
                    id: deviceField
                    Kirigami.FormData.label: "This device's name:"
                }
                Kirigami.PasswordField {
                    id: current
                    visible: !page.copying
                    Kirigami.FormData.label: "Current master password:"
                    onAccepted: page.finish()
                }
            }
            Hint {
                visible: page.copying
                text: "For when the current master password is lost. The entries go into a new vault with a new master password; the old vault stays as it is."
            }
            StoreFields {
                id: newStore
                Layout.fillWidth: true
                visible: page.copying
                twinFormLayouts: foundForm
                label: "New vault folder or address (empty):"
            }
            Kirigami.FormLayout {
                Layout.fillWidth: true
                visible: page.copying
                twinFormLayouts: foundForm
                QQC2.TextField { id: nameField; Kirigami.FormData.label: "Vault name:" }
                Kirigami.PasswordField { id: master; Kirigami.FormData.label: "Master password (new):" }
                Kirigami.PasswordField { id: master2; Kirigami.FormData.label: "Repeat master password:"; onAccepted: page.finish() }
            }
        }

        Kirigami.InlineMessage {
            id: error
            Layout.fillWidth: true
            type: Kirigami.MessageType.Error
            visible: text !== ""
        }
        RowLayout {
            Layout.alignment: Qt.AlignHCenter
            QQC2.BusyIndicator { running: page.busy; visible: page.busy }
            QQC2.Button {
                highlighted: page.now.kind !== "sheets" || typed.check.complete
                enabled: !page.busy && (page.now.kind !== "sheets" || typed.check.complete)
                text: page.now.kind === "unlock" ? "Open"
                    : page.now.kind !== "found" ? "Continue"
                    : page.copying ? "Copy into a new vault" : "Add this device"
                onClicked: {
                    if (page.now.kind === "sheets")
                        page.go("typed", { text: typed.text })
                    else if (page.now.kind === "unlock")
                        page.unlock()
                    else if (page.now.kind === "store")
                        page.go("reach", storeRow.values())
                    else
                        page.finish()
                }
            }
        }
    }
}
