import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import io.github.rootvaultapp.Rootvault

// The generator: passwords, passphrases, usernames and email addresses, with presets
// and the history of generated values. With `insert`, "Use" hands the value back.
ReadablePage {
    id: page
    title: "Generator"
    property var insert: null
    // "password", "passphrase", "username" or "email".
    property string kind: "password"
    property string site: ""

    property var gen: ({ emails: [], catchAll: "", presets: [], defaults: {}, maxLength: 1024, readOnly: true })
    property string value: ""
    // What the generator made and its entropy, so an edit is rated from it.
    property string origin: ""
    property real bits: 0
    property var rating: ({ score: 0, text: "", rows: [] })
    property bool recorded: false
    property bool loading: true
    readonly property var kinds: ["password", "passphrase", "username", "email"]
    readonly property bool secretKind: kind === "password" || kind === "passphrase"

    function win() { return applicationWindow() }

    actions: [
        Kirigami.Action {
            text: "Use"
            icon.name: "dialog-ok-apply"
            visible: page.insert !== null
            enabled: page.value !== ""
            shortcut: "Ctrl+Return"
            onTriggered: page.use()
        },
        Kirigami.Action {
            text: "Copy"
            icon.name: "edit-copy"
            enabled: page.value !== ""
            shortcut: "Ctrl+Shift+C"
            onTriggered: page.copy()
        },
        Kirigami.Action {
            text: "Generate another"
            icon.name: "view-refresh"
            shortcut: "Ctrl+R"
            onTriggered: page.generate()
        },
        Kirigami.Action {
            text: "History"
            icon.name: "document-open-recent"
            onTriggered: page.win().pageStack.layers.push(Qt.resolvedUrl("GenHistoryPage.qml"))
        }
    ]

    Component.onCompleted: {
        loadState()
        kindBox.currentIndex = Math.max(0, kinds.indexOf(kind))
        const d = gen.defaults
        loadPassword(gen.defaultSpec && gen.defaultSpec.password ? gen.defaultSpec.password : d.password)
        loadPassphrase(d.passphrase)
        unStyle.currentIndex = d.username.style === "random" ? 1 : 0
        unLength.value = d.username.length
        unDigits.value = d.username.digits
        unCap.checked = d.username.capitalize
        emSite.text = site
        loading = false
        generate()
        valueField.forceActiveFocus()
    }

    function loadState() {
        gen = JSON.parse(Controller.query("generator", "{}"))
        emEmails.text = gen.emails.join(", ")
        emCatch.text = gen.catchAll
    }

    function loadPassword(o) {
        if (!o) return
        pwLength.value = o.length
        const exact = o.exact || {}
        for (let i = 0; i < setRows.count; i++) {
            const r = setRows.itemAt(i)
            const set = r.set
            r.load(!o[set] ? 0 : (exact[set] !== undefined ? 2 : 1), exact[set] !== undefined ? exact[set] : 1)
        }
        pwAmbig.checked = o.avoid_ambiguous
    }

    function loadPassphrase(o) {
        if (!o) return
        ppWords.value = o.words
        ppSep.text = o.separator
        ppCap.checked = o.capitalize
        ppNum.checked = o.number
        ppShort.checked = o.short_words
    }

    function loadSpec(spec) {
        loading = true
        if (spec.password) {
            kindBox.currentIndex = 0
            loadPassword(spec.password)
        } else if (spec.passphrase) {
            kindBox.currentIndex = 1
            loadPassphrase(spec.passphrase)
        }
        loading = false
        generate()
    }

    function passwordOptions() {
        const o = { length: pwLength.value, min_each: 1, avoid_ambiguous: pwAmbig.checked, exact: {} }
        for (let i = 0; i < setRows.count; i++) {
            const r = setRows.itemAt(i)
            o[r.set] = r.mode !== 0
            if (r.mode === 2)
                o.exact[r.set] = r.count
        }
        return o
    }

    function passphraseOptions() {
        return { words: ppWords.value, separator: ppSep.text, capitalize: ppCap.checked, number: ppNum.checked, short_words: ppShort.checked }
    }

    function spec() {
        return kind === "password" ? { password: passwordOptions() } : { passphrase: passphraseOptions() }
    }

    function generate() {
        if (loading) return
        const r = JSON.parse(Controller.query("generate", JSON.stringify({
            kind: kind,
            password: passwordOptions(),
            passphrase: passphraseOptions(),
            username: { style: unStyle.currentIndex === 0 ? "memorable" : "random", length: unLength.value, digits: unDigits.value, capitalize: unCap.checked },
            email: { mode: emMode.currentIndex, base: emBase.currentIndex, site: emSite.text },
        })))
        problem.text = r.error || ""
        recorded = false
        value = r.value || ""
        origin = value
        bits = r.bits || 0
        valueField.text = value
        rate()
    }

    function rate() {
        rating = secretKind ? JSON.parse(Controller.query("rate", JSON.stringify({ value: value, origin: origin, bits: bits }))) : { score: 0, text: "", rows: [] }
    }

    // Remember the shown value in the vault's generator history (once).
    function record() {
        if (recorded || value === "") return
        recorded = true
        win().call("recordGenerated", { kind: kind, value: value }, null, function(e) { win().toast("Could not save the value in the history: " + e) })
    }

    function copy() {
        if (value === "") return
        Controller.copyText(value, secretKind, "Generated value")
        record()
    }

    function use() {
        if (value === "" || !insert) return
        record()
        insert(value)
        win().pageStack.layers.pop()
    }

    function saveAddresses() {
        const emails = emEmails.text.split(",").map(function(e) { return e.trim() }).filter(function(e) { return e !== "" })
        win().call("setPrefs", { emails: emails, catchAll: emCatch.text }, function() {
            loading = true
            loadState()
            loading = false
            generate()
            win().toast("Addresses saved.")
        })
    }

    function savePreset() {
        const name = presetName.text.trim()
        if (name === "") return
        win().call("savePreset", { name: name, spec: spec() }, function() {
            presetName.text = ""
            loadState()
        })
    }

    onKindChanged: {
        if (!loading) generate()
    }

    ColumnLayout {
        spacing: Kirigami.Units.largeSpacing

        QQC2.TextField {
            id: valueField
            Layout.fillWidth: true
            horizontalAlignment: Text.AlignHCenter
            font.family: "monospace"
            font.pointSize: Kirigami.Theme.defaultFont.pointSize * 1.3
            QQC2.ToolTip.text: "Type to change the value; the strength follows"
            QQC2.ToolTip.visible: hovered
            onTextEdited: {
                page.value = text
                page.recorded = false
                problem.text = ""
                page.rate()
            }
            onAccepted: page.insert ? page.use() : page.copy()
        }
        Kirigami.InlineMessage {
            id: problem
            Layout.fillWidth: true
            type: Kirigami.MessageType.Error
            visible: text !== ""
        }
        RowLayout {
            Layout.alignment: Qt.AlignHCenter
            visible: page.secretKind && page.value !== ""
            spacing: 2
            Repeater {
                model: 4
                Rectangle {
                    required property int index
                    width: Kirigami.Units.gridUnit * 3
                    height: Kirigami.Units.smallSpacing * 2
                    radius: height / 2
                    readonly property int score: Math.max(1, page.rating.score)
                    color: index >= score ? Kirigami.Theme.disabledTextColor
                         : score <= 1 ? Kirigami.Theme.negativeTextColor
                         : score === 2 ? Kirigami.Theme.neutralTextColor : Kirigami.Theme.positiveTextColor
                    opacity: index >= score ? 0.3 : 1
                }
            }
        }
        QQC2.Label {
            Layout.fillWidth: true
            visible: page.secretKind && text !== ""
            text: page.rating.text
            horizontalAlignment: Text.AlignHCenter
            wrapMode: Text.Wrap
        }
        GridLayout {
            Layout.alignment: Qt.AlignHCenter
            visible: page.secretKind && page.rating.rows.length > 0
            columns: 3
            columnSpacing: Kirigami.Units.largeSpacing
            rowSpacing: 0
            Repeater {
                model: page.rating.header || []
                QQC2.Label { required property string modelData; text: modelData; font: Kirigami.Theme.smallFont; opacity: 0.7 }
            }
            Repeater {
                model: page.rating.rows
                QQC2.Label { required property string modelData; text: modelData; font: Kirigami.Theme.smallFont; opacity: 0.7 }
            }
        }

        Kirigami.FormLayout {
            Layout.fillWidth: true

            QQC2.ComboBox {
                id: kindBox
                Kirigami.FormData.label: "Generate:"
                model: ["Password", "Passphrase", "Username", "Email address"]
                onActivated: page.kind = page.kinds[currentIndex]
                onCurrentIndexChanged: page.kind = page.kinds[currentIndex]
            }

            // Password
            Kirigami.Separator {
                visible: page.kind === "password"
                Kirigami.FormData.isSection: true
                Kirigami.FormData.label: "Password"
            }
            QQC2.SpinBox {
                id: pwLength
                visible: page.kind === "password"
                Kirigami.FormData.label: "Length:"
                from: 1
                to: page.gen.maxLength
                editable: true
                onValueModified: page.generate()
            }
            Repeater {
                id: setRows
                model: [["lower", "Lowercase letters (a–z):"], ["upper", "Uppercase letters (A–Z):"], ["digits", "Digits (0–9):"], ["symbols", "Symbols:"]]
                RowLayout {
                    id: setRow
                    required property var modelData
                    readonly property string set: modelData[0]
                    property int mode: modeBox.currentIndex
                    property int count: countBox.value
                    visible: page.kind === "password"
                    Kirigami.FormData.label: modelData[1]
                    function load(m, n) {
                        modeBox.currentIndex = m
                        countBox.value = n
                    }
                    QQC2.ComboBox {
                        id: modeBox
                        model: ["Off", "On", "Exactly"]
                        currentIndex: 1
                        onActivated: page.generate()
                        QQC2.ToolTip.text: "On: anywhere in the password, at least once. Exactly: a fixed number, for a site with such a rule."
                        QQC2.ToolTip.visible: hovered
                    }
                    QQC2.SpinBox {
                        id: countBox
                        visible: modeBox.currentIndex === 2
                        from: 0
                        to: page.gen.maxLength
                        value: 1
                        editable: true
                        onValueModified: page.generate()
                    }
                }
            }
            QQC2.CheckBox {
                id: pwAmbig
                visible: page.kind === "password"
                text: "Avoid look-alike characters (l, 1, O, 0 …)"
                onToggled: page.generate()
            }

            // Passphrase
            Kirigami.Separator {
                visible: page.kind === "passphrase"
                Kirigami.FormData.isSection: true
                Kirigami.FormData.label: "Passphrase"
            }
            QQC2.SpinBox {
                id: ppWords
                visible: page.kind === "passphrase"
                Kirigami.FormData.label: "Words:"
                from: 1
                to: 64
                editable: true
                onValueModified: page.generate()
            }
            QQC2.TextField {
                id: ppSep
                visible: page.kind === "passphrase"
                Kirigami.FormData.label: "Separator:"
                onTextEdited: page.generate()
            }
            QQC2.CheckBox { id: ppCap; visible: page.kind === "passphrase"; text: "Capitalize the words"; onToggled: page.generate() }
            QQC2.CheckBox { id: ppNum; visible: page.kind === "passphrase"; text: "Add a number"; onToggled: page.generate() }
            QQC2.CheckBox { id: ppShort; visible: page.kind === "passphrase"; text: "Short words"; onToggled: page.generate() }

            // Username
            Kirigami.Separator {
                visible: page.kind === "username"
                Kirigami.FormData.isSection: true
                Kirigami.FormData.label: "Username"
            }
            QQC2.ComboBox {
                id: unStyle
                visible: page.kind === "username"
                Kirigami.FormData.label: "Style:"
                model: ["Memorable (two words)", "Random letters and digits"]
                onActivated: page.generate()
            }
            QQC2.SpinBox {
                id: unLength
                visible: page.kind === "username" && unStyle.currentIndex === 1
                Kirigami.FormData.label: "Length:"
                from: 1
                to: page.gen.maxLength
                editable: true
                onValueModified: page.generate()
            }
            QQC2.SpinBox {
                id: unDigits
                visible: page.kind === "username" && unStyle.currentIndex === 0
                Kirigami.FormData.label: "Digits at the end:"
                from: 0
                to: page.gen.maxLength
                editable: true
                onValueModified: page.generate()
            }
            QQC2.CheckBox { id: unCap; visible: page.kind === "username" && unStyle.currentIndex === 0; text: "Capitalize"; onToggled: page.generate() }

            // Email
            Kirigami.Separator {
                visible: page.kind === "email"
                Kirigami.FormData.isSection: true
                Kirigami.FormData.label: "Email address"
            }
            QQC2.ComboBox {
                id: emMode
                visible: page.kind === "email"
                Kirigami.FormData.label: "Kind:"
                model: ["Plus address (name+site@…)", "Random address at your catch-all domain"]
                onActivated: page.generate()
            }
            QQC2.ComboBox {
                id: emBase
                visible: page.kind === "email" && emMode.currentIndex === 0
                Kirigami.FormData.label: "Your address:"
                model: page.gen.emails
                onActivated: page.generate()
            }
            QQC2.TextField {
                id: emSite
                visible: page.kind === "email" && emMode.currentIndex === 0
                Kirigami.FormData.label: "Site name:"
                onTextEdited: page.generate()
            }
            Kirigami.Separator {
                visible: page.kind === "email"
                Kirigami.FormData.isSection: true
                Kirigami.FormData.label: "Your addresses"
            }
            QQC2.TextField {
                id: emEmails
                visible: page.kind === "email"
                Kirigami.FormData.label: "Email addresses:"
                placeholderText: "Separate with commas"
                enabled: !page.gen.readOnly
                onAccepted: page.saveAddresses()
            }
            QQC2.TextField {
                id: emCatch
                visible: page.kind === "email"
                Kirigami.FormData.label: "Catch-all domain:"
                placeholderText: "example.com"
                enabled: !page.gen.readOnly
                onAccepted: page.saveAddresses()
            }
            QQC2.Button {
                visible: page.kind === "email"
                enabled: !page.gen.readOnly
                text: "Save addresses"
                icon.name: "document-save"
                onClicked: page.saveAddresses()
            }
            QQC2.Label {
                visible: page.kind === "email"
                text: "Saved in the vault, so every device offers them."
                opacity: 0.7
            }

            // Presets
            Kirigami.Separator {
                visible: page.secretKind
                Kirigami.FormData.isSection: true
                Kirigami.FormData.label: "Presets"
            }
            QQC2.Label {
                visible: page.secretKind
                Layout.maximumWidth: Kirigami.Units.gridUnit * 24
                wrapMode: Text.Wrap
                text: page.gen.presets.length === 0 ? "No presets yet." : "The starred preset is the default: the generator opens with it on every device."
                opacity: 0.7
            }
            Repeater {
                model: page.secretKind ? page.gen.presets : []
                RowLayout {
                    id: preset
                    required property var modelData
                    QQC2.Button {
                        text: preset.modelData.name
                        flat: true
                        QQC2.ToolTip.text: "Load: " + preset.modelData.describe
                        QQC2.ToolTip.visible: hovered
                        onClicked: page.loadSpec(preset.modelData.spec)
                    }
                    QQC2.Label { text: preset.modelData.describe; opacity: 0.7; elide: Text.ElideRight; Layout.maximumWidth: Kirigami.Units.gridUnit * 14 }
                    QQC2.ToolButton {
                        icon.name: preset.modelData.default ? "starred-symbolic" : "non-starred-symbolic"
                        enabled: !page.gen.readOnly
                        text: preset.modelData.default ? "The generator starts with this preset (click: no default)" : "Start the generator with this preset"
                        display: QQC2.AbstractButton.IconOnly
                        QQC2.ToolTip.text: text
                        QQC2.ToolTip.visible: hovered
                        onClicked: page.win().call("setDefaultPreset", { name: preset.modelData.default ? "" : preset.modelData.name }, function() { page.loadState() })
                    }
                    QQC2.ToolButton {
                        icon.name: "edit-delete"
                        enabled: !page.gen.readOnly
                        text: "Delete this preset"
                        display: QQC2.AbstractButton.IconOnly
                        QQC2.ToolTip.text: text
                        QQC2.ToolTip.visible: hovered
                        onClicked: page.win().call("removePreset", { name: preset.modelData.name }, function() { page.loadState() })
                    }
                }
            }
            RowLayout {
                visible: page.secretKind
                Kirigami.FormData.label: "Save these settings as:"
                QQC2.TextField {
                    id: presetName
                    enabled: !page.gen.readOnly
                    placeholderText: "Preset name"
                    onAccepted: page.savePreset()
                }
                QQC2.Button {
                    text: "Save"
                    enabled: !page.gen.readOnly && presetName.text.trim() !== ""
                    onClicked: page.savePreset()
                }
            }
        }
    }
}
