import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import io.github.rootvaultapp.Rootvault

// Preferences: locking, clipboard, the tray icon, the browser extension and the open
// vault's Wi-Fi sync. Changes apply at once.
ReadablePage {
    id: page
    // Room for the labels beside the fields.
    maxContentWidth: Kirigami.Units.gridUnit * 44
    title: "Preferences"
    property var s: JSON.parse(Controller.settings)
    property var browser: ({ paired: [], dirs: [] })
    property bool loading: true
    readonly property var vaultHeader: Controller.view === "" ? null : JSON.parse(Controller.view)
    property var wifi: ({ import: false, export: false, available: true, text: "" })
    property bool wifiBusy: true

    function win() { return applicationWindow() }
    function loadBrowser() { browser = JSON.parse(Controller.query("browserInfo", "{}")) || { paired: [], dirs: [] } }

    Component.onCompleted: {
        idle.value = s.idle_lock_minutes
        screen.checked = s.lock_on_screen_lock
        clip.value = s.clipboard_seconds
        tray.checked = s.tray
        ext.checked = s.browser_extension
        loadBrowser()
        loading = false
        if (vaultHeader)
            win().call("wifiStatus", {}, d => wifiShow(d.status))
    }

    // Wi-Fi sync of the open vault (per vault and per computer).
    function wifiShow(st) {
        wifiBusy = true
        wifi = st
        wifiImport.checked = st.import
        wifiExport.checked = st.export
        wifiBusy = false
    }
    function wifiTell(d, manual) {
        if (d.summary)
            win().toast(d.summary)
        for (const p of d.problems)
            win().toast(p)
        if (manual && !d.summary && d.problems.length === 0)
            win().toast("Wi-Fi: everything is up to date.")
        wifiShow(d.status)
    }
    function wifiSet() {
        if (wifiBusy) return
        wifiBusy = true
        win().call("wifiSet", { import: wifiImport.checked, export: wifiExport.checked }, d => wifiTell(d, false),
                   e => { win().toast("Could not change the Wi-Fi sync: " + e); win().call("wifiStatus", {}, d => wifiShow(d.status)) })
    }

    function save() {
        if (loading) return
        const n = Object.assign({}, JSON.parse(Controller.settings))
        n.idle_lock_minutes = idle.value
        n.lock_on_screen_lock = screen.checked
        n.clipboard_seconds = clip.value
        n.tray = tray.checked
        n.browser_extension = ext.checked
        Controller.saveSettings(JSON.stringify(n))
    }

    function browserChange(name, args) {
        const r = JSON.parse(Controller.query(name, JSON.stringify(args)))
        if (r && r.error) win().toast(r.error)
        else if (r && r.message) win().toast(r.message)
        loadBrowser()
    }

    Kirigami.FormLayout {
        Kirigami.Separator { Kirigami.FormData.isSection: true; Kirigami.FormData.label: "Locking" }
        QQC2.SpinBox {
            id: idle
            Kirigami.FormData.label: "Lock after no input for (minutes):"
            from: 0
            to: 2147483647
            editable: true
            onValueModified: page.save()
        }
        QQC2.Label {
            Layout.maximumWidth: Kirigami.Units.gridUnit * 24
            wrapMode: Text.Wrap
            color: idle.value === 0 ? Kirigami.Theme.neutralTextColor : Kirigami.Theme.textColor
            opacity: idle.value === 0 ? 1 : 0.7
            text: idle.value === 0 ? "Never locks on its own: while Rootvault runs unlocked, anyone at this computer can open the vault"
                                   : "Typing, clicking or scrolling in Rootvault counts as input · 0 = never"
        }
        QQC2.CheckBox {
            id: screen
            text: "Lock when the screen locks"
            onToggled: page.save()
        }
        QQC2.Label {
            Layout.maximumWidth: Kirigami.Units.gridUnit * 24
            wrapMode: Text.Wrap
            opacity: 0.7
            text: "Rootvault always locks when the computer goes to sleep and when its window is closed."
        }

        Kirigami.Separator { Kirigami.FormData.isSection: true; Kirigami.FormData.label: "Clipboard" }
        QQC2.SpinBox {
            id: clip
            Kirigami.FormData.label: "Clear copied secrets after (seconds):"
            from: 0
            to: 2147483647
            editable: true
            onValueModified: page.save()
        }
        QQC2.Label {
            Layout.maximumWidth: Kirigami.Units.gridUnit * 24
            wrapMode: Text.Wrap
            color: clip.value === 0 ? Kirigami.Theme.neutralTextColor : Kirigami.Theme.textColor
            opacity: clip.value === 0 ? 1 : 0.7
            text: clip.value === 0 ? "Copied secrets stay in the clipboard until Rootvault locks or something else is copied; other apps can read them there"
                                   : "Only if the clipboard still holds the copied value · 0 = never"
        }

        Kirigami.Separator { Kirigami.FormData.isSection: true; Kirigami.FormData.label: "System tray" }
        QQC2.CheckBox {
            id: tray
            text: "Show an icon in the system tray"
            onToggled: page.save()
        }
        QQC2.Label {
            Layout.maximumWidth: Kirigami.Units.gridUnit * 24
            wrapMode: Text.Wrap
            opacity: 0.7
            text: "Closing the window then keeps Rootvault running in the tray, locked."
        }

        Kirigami.Separator { Kirigami.FormData.isSection: true; Kirigami.FormData.label: "Browser extension" }
        QQC2.CheckBox {
            id: ext
            text: "Browser extension"
            onToggled: page.save()
        }
        QQC2.Label {
            Layout.maximumWidth: Kirigami.Units.gridUnit * 24
            wrapMode: Text.Wrap
            opacity: 0.7
            text: "Lets the Rootvault extension in your browsers fill and save logins of the open vault. Sets up Firefox, Zen and other Firefox-based browsers, and Chromium, Brave and the other Chromium-based browsers found for this user. Browsers must be allowed once; they get a login only when you pick it there."
        }
        Repeater {
            model: page.browser.paired
            RowLayout {
                id: paired
                required property var modelData
                Kirigami.FormData.label: paired.modelData === page.browser.paired[0] ? "Allowed browsers:" : ""
                QQC2.Label {
                    text: paired.modelData.name + " · allowed on " + applicationWindow().showDate(Qt.formatDate(new Date(paired.modelData.added * 1000), "yyyy-MM-dd"))
                    textFormat: Text.PlainText
                }
                QQC2.ToolButton {
                    icon.name: "edit-delete"
                    text: "Remove " + paired.modelData.name
                    display: QQC2.AbstractButton.IconOnly
                    QQC2.ToolTip.text: "Remove this browser"
                    QQC2.ToolTip.visible: hovered
                    onClicked: page.browserChange("browserForget", { id: paired.modelData.id })
                }
            }
        }

        Kirigami.Separator { Kirigami.FormData.isSection: true; Kirigami.FormData.label: "Other Chromium-based browsers" }
        QQC2.Label {
            Layout.maximumWidth: Kirigami.Units.gridUnit * 24
            wrapMode: Text.Wrap
            opacity: 0.7
            text: "A Chromium-based browser that is not set up by itself looks for the connector in a folder of its own, usually NativeMessagingHosts in its profile folder (for example ~/.config/my-browser/NativeMessagingHosts). Add that folder here."
        }
        Repeater {
            model: page.browser.dirs
            RowLayout {
                id: dir
                required property var modelData
                QQC2.Label { text: dir.modelData.label; textFormat: Text.PlainText }
                QQC2.ToolButton {
                    icon.name: "edit-delete"
                    text: "Remove " + dir.modelData.label
                    display: QQC2.AbstractButton.IconOnly
                    QQC2.ToolTip.text: "Remove this folder"
                    QQC2.ToolTip.visible: hovered
                    onClicked: page.browserChange("browserRemoveDir", { dir: dir.modelData.dir })
                }
            }
        }
        RowLayout {
            Kirigami.FormData.label: "Add a folder:"
            QQC2.TextField {
                id: newDir
                placeholderText: "NativeMessagingHosts folder"
                Layout.preferredWidth: Kirigami.Units.gridUnit * 16
                onAccepted: add.clicked()
            }
            QQC2.Button {
                id: add
                text: "Add"
                enabled: newDir.text.trim() !== ""
                onClicked: {
                    page.browserChange("browserAddDir", { dir: newDir.text.trim() })
                    newDir.text = ""
                }
            }
        }

        Kirigami.Separator { visible: page.vaultHeader !== null; Kirigami.FormData.isSection: true; Kirigami.FormData.label: "Wi-Fi networks" }
        QQC2.Label {
            visible: page.vaultHeader !== null
            Layout.maximumWidth: Kirigami.Units.gridUnit * 24
            wrapMode: Text.Wrap
            opacity: 0.7
            textFormat: Text.PlainText
            text: "Keeps the Wi-Fi networks of the vault “" + (page.vaultHeader ? page.vaultHeader.name : "") + "” and this computer's networks (NetworkManager) in step. Each computer chooses for itself; the vault keeps the networks as items of the type Wi-Fi Network."
        }
        QQC2.CheckBox {
            id: wifiImport
            visible: page.vaultHeader !== null
            enabled: !page.wifiBusy
            text: "Save this computer's networks in the vault"
            onToggled: page.wifiSet()
        }
        QQC2.Label {
            visible: page.vaultHeader !== null
            Layout.maximumWidth: Kirigami.Units.gridUnit * 24
            wrapMode: Text.Wrap
            opacity: 0.7
            text: "New networks and changed passwords on this computer go into the vault."
        }
        QQC2.CheckBox {
            id: wifiExport
            visible: page.vaultHeader !== null
            enabled: !page.wifiBusy
            text: "Set up the vault's networks on this computer"
            onToggled: page.wifiSet()
        }
        QQC2.Label {
            visible: page.vaultHeader !== null
            Layout.maximumWidth: Kirigami.Units.gridUnit * 24
            wrapMode: Text.Wrap
            opacity: 0.7
            text: "Saved for your user only. A network you remove here stays in the vault; one moved to the vault's trash is removed here."
        }
        QQC2.Label {
            visible: page.vaultHeader !== null
            Kirigami.FormData.label: "Status:"
            Layout.maximumWidth: Kirigami.Units.gridUnit * 24
            wrapMode: Text.Wrap
            textFormat: Text.PlainText
            text: page.wifi.text
        }
        QQC2.Button {
            visible: page.vaultHeader !== null
            text: "Sync now"
            icon.name: "view-refresh"
            enabled: !page.wifiBusy && (page.wifi.import || page.wifi.export)
            onClicked: {
                page.wifiBusy = true
                page.win().call("wifiSyncNow", {}, d => page.wifiTell(d, true), e => { page.win().toast(e); page.wifiBusy = false })
            }
        }
    }
}
