import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import io.github.rootvaultapp.Rootvault

// The open vault: search, filters and the list on the left, the selected item on the right.
Kirigami.Page {
    id: page
    padding: 0
    readonly property var view: Controller.view === "" ? ({}) : JSON.parse(Controller.view)
    readonly property bool readOnly: view.readOnly === true
    property string selected: ""
    property var filter: ({ active: true, archived: false, trash: false, types: [], tags: [], allTags: true })
    property var list: ({ rows: [], other: [0, 0, 0] })
    property var item: null

    title: view.name || "Vault"

    function win() { return applicationWindow() }

    // Open a tool page (generator, devices, security …) above the vault.
    function tool(file, props) {
        win().pageStack.layers.push(Qt.resolvedUrl(file), props || {})
    }

    // What the banner button does.
    function bannerAction(action) {
        if (action === "fork")
            tool("ForkPage.qml")
        else if (action === "alerts")
            tool("AlertsPage.qml")
        else if (action === "security")
            tool("SecurityPage.qml")
        else if (action === "devices")
            tool("DevicesPage.qml")
    }

    Component {
        id: aboutPage
        Kirigami.AboutPage {
            aboutData: ({
                displayName: "Rootvault",
                productName: "rootvault",
                componentName: "rootvault",
                programIconName: "io.github.rootvaultapp.Rootvault",
                shortDescription: "Serverless password manager with a signed membership chain and post-quantum hybrid encryption.",
                homepage: "https://github.com/rootvaultapp/rootvault",
                bugAddress: "https://github.com/rootvaultapp/rootvault/issues",
                version: Controller.version,
                otherText: "",
                authors: [],
                credits: [],
                translators: [],
                licenses: [{ name: "MIT", text: "MIT License", spdx: "MIT" }],
                copyrightStatement: "",
                desktopFileName: "io.github.rootvaultapp.Rootvault",
            })
        }
    }

    // Show the items of one tag (the Tags page).
    function filterTag(id) {
        setFilter({ active: true, archived: false, trash: false, types: [], tags: [id], allTags: true })
    }

    function refresh() {
        list = JSON.parse(Controller.items(search.text, JSON.stringify(filter)))
        const d = selected === "" ? null : JSON.parse(Controller.detail(selected))
        item = d
    }

    function isDefaultFilter() {
        return filter.active && !filter.archived && !filter.trash && filter.types.length === 0 && filter.tags.length === 0 && filter.allTags
    }

    function setFilter(f) {
        filter = f
        refresh()
    }

    function toggleIn(listName, id) {
        const f = Object.assign({}, filter)
        const l = f[listName].slice()
        const i = l.indexOf(id)
        if (i >= 0) l.splice(i, 1); else l.push(id)
        f[listName] = l
        setFilter(f)
    }

    function select(id) {
        selected = id
        refresh()
    }

    // Item actions; the vault view comes back with the answer.
    function itemOp(op, args, msg) {
        win().call(op, args, function(r) {
            if (typeof r === "string" && r !== "") win().toast(r)
            else if (msg) win().toast(msg)
        })
    }

    function live() { return item !== null && !item.trashed }

    function newItem(template) {
        win().pageStack.layers.push(Qt.resolvedUrl("EditorPage.qml"), { itemId: "", template: template })
    }

    function editItem() {
        if (live() && !readOnly)
            win().pageStack.layers.push(Qt.resolvedUrl("EditorPage.qml"), { itemId: selected, template: "" })
    }

    Connections {
        target: Controller
        function onRevisionChanged() { page.refresh() }
    }
    Component.onCompleted: refresh()

    actions: [
        Kirigami.Action {
            id: newAction
            text: "New"
            icon.name: "list-add"
            visible: !page.readOnly
            Kirigami.Action { text: "Login"; shortcut: "Ctrl+N"; onTriggered: page.newItem("login") }
            Kirigami.Action { separator: true }
            Kirigami.Action {
                text: "New item type…"
                onTriggered: page.tool("TypeEditorPage.qml", { typeId: "", thenItem: true })
            }
        },
        Kirigami.Action {
            text: "Edit"
            icon.name: "document-edit"
            shortcut: "Ctrl+E"
            visible: page.live() && !page.readOnly
            onTriggered: page.editItem()
        },
        Kirigami.Action {
            text: "Item"
            icon.name: "view-more-symbolic"
            visible: page.item !== null && !page.readOnly
            Kirigami.Action {
                text: page.item && page.item.archived ? "Move out of the archive" : "Archive"
                icon.name: "archive-insert"
                visible: page.live()
                onTriggered: page.itemOp("archive", { id: page.selected, archived: !page.item.archived }, page.item.archived ? "Moved out of the archive." : "Archived.")
            }
            Kirigami.Action {
                text: "Move to the trash"
                icon.name: "edit-delete"
                visible: page.live()
                onTriggered: page.itemOp("trash", { id: page.selected })
            }
            Kirigami.Action {
                text: "Restore"
                icon.name: "edit-undo"
                visible: page.item !== null && page.item.trashed
                onTriggered: page.itemOp("restore", { id: page.selected }, "Restored.")
            }
            Kirigami.Action {
                text: "History"
                icon.name: "view-history"
                onTriggered: historyDialog.openFor(page.selected)
            }
        },
        Kirigami.Action {
            text: "Menu"
            icon.name: "application-menu"
            displayHint: Kirigami.DisplayHint.IconOnly
            Kirigami.Action { text: "Password generator"; icon.name: "password-generate"; shortcut: "Ctrl+G"; onTriggered: page.tool("GeneratorPage.qml") }
            Kirigami.Action { text: "Tags"; icon.name: "tag"; onTriggered: page.tool("TagsPage.qml") }
            Kirigami.Action { text: "Item types"; icon.name: "document-properties"; onTriggered: page.tool("TypesPage.qml") }
            Kirigami.Action { text: "Import…"; icon.name: "document-import"; onTriggered: page.tool("ImportPage.qml") }
            Kirigami.Action { text: "Export…"; icon.name: "document-export"; onTriggered: page.tool("ExportPage.qml") }
            Kirigami.Action { separator: true }
            Kirigami.Action { text: "Watchtower"; icon.name: "security-medium"; onTriggered: page.tool("AuditPage.qml") }
            Kirigami.Action { text: "Devices"; icon.name: "computer"; onTriggered: page.tool("DevicesPage.qml") }
            Kirigami.Action { text: "Security"; icon.name: "security-high"; onTriggered: page.tool("SecurityPage.qml") }
            Kirigami.Action { text: "Vault store"; icon.name: "folder-cloud"; onTriggered: page.tool("StorePage.qml") }
            Kirigami.Action { text: "Sub-vaults"; icon.name: "folder-link"; onTriggered: page.tool("LinksPage.qml") }
            Kirigami.Action { text: "Alerts"; icon.name: "dialog-warning"; onTriggered: page.tool("AlertsPage.qml") }
            Kirigami.Action { text: "Switch vault"; icon.name: "folder-sync"; onTriggered: win().call("closeVault", {}, function() { win().showPicker() }) }
            Kirigami.Action { separator: true }
            Kirigami.Action { text: "Preferences"; icon.name: "configure"; shortcut: "Ctrl+,"; onTriggered: page.tool("PrefsPage.qml") }
            Kirigami.Action { text: "Lock"; icon.name: "system-lock-screen"; shortcut: "Ctrl+L"; onTriggered: Controller.lock() }
            Kirigami.Action { text: "About Rootvault"; icon.name: "help-about"; onTriggered: page.win().pageStack.layers.push(aboutPage) }
            Kirigami.Action { text: "Quit"; icon.name: "application-exit"; shortcut: "Ctrl+Q"; onTriggered: { applicationWindow().rememberSize(); Qt.quit() } }
        }
    ]

    // The item types offered under "New" (Login has its own entry with Ctrl+N).
    Instantiator {
        model: page.view.templates || []
        delegate: Kirigami.Action {
            required property var modelData
            text: modelData.name
            visible: modelData.id !== "login"
            onTriggered: page.newItem(modelData.id)
        }
        // Above the separator and "New item type…".
        onObjectAdded: (index, object) => {
            const c = Array.from(newAction.children)
            c.splice(1 + index, 0, object)
            newAction.children = c
        }
        onObjectRemoved: (index, object) => {
            const c = Array.from(newAction.children)
            c.splice(c.indexOf(object), 1)
            newAction.children = c
        }
    }

    Shortcut { sequence: "Ctrl+B"; onActivated: if (page.item) Controller.copyItem(page.selected, "username") }
    Shortcut { sequence: "Ctrl+Shift+C"; onActivated: if (page.item) Controller.copyItem(page.selected, "password") }
    Shortcut { sequence: "Ctrl+T"; onActivated: if (page.item) Controller.copyItem(page.selected, "totp") }
    Shortcut {
        sequence: "Ctrl+U"
        onActivated: {
            if (!page.item) return
            const u = Controller.itemUrl(page.selected)
            if (u === "") win().toast("This item has no web address.")
            else Qt.openUrlExternally(u)
        }
    }
    Shortcut { sequence: "Ctrl+F"; onActivated: search.forceActiveFocus() }
    Shortcut { sequence: "Ctrl+Shift+F"; onActivated: filterButton.checked = !filterButton.checked }

    ColumnLayout {
        anchors.fill: parent
        spacing: 0

        Kirigami.InlineMessage {
            Layout.fillWidth: true
            visible: page.view.banner !== undefined && page.view.banner.text !== ""
            type: Kirigami.MessageType.Warning
            position: Kirigami.InlineMessage.Position.Header
            text: page.view.banner ? page.view.banner.text : ""
            actions: [
                Kirigami.Action {
                    text: page.view.banner ? page.view.banner.button : ""
                    visible: text !== ""
                    onTriggered: page.bannerAction(page.view.banner.action)
                }
            ]
        }
        Kirigami.InlineMessage {
            Layout.fillWidth: true
            visible: Controller.syncError !== ""
            type: Kirigami.MessageType.Warning
            position: Kirigami.InlineMessage.Position.Header
            text: Controller.syncError
        }
        Kirigami.InlineMessage {
            Layout.fillWidth: true
            visible: !!page.view.pendingUpload
            type: Kirigami.MessageType.Information
            position: Kirigami.InlineMessage.Position.Header
            text: page.view.pendingUpload || ""
        }

        QQC2.SplitView {
            Layout.fillWidth: true
            Layout.fillHeight: true

            // ---- list
            ColumnLayout {
                QQC2.SplitView.preferredWidth: Kirigami.Units.gridUnit * 18
                QQC2.SplitView.minimumWidth: Kirigami.Units.gridUnit * 12
                spacing: 0

                RowLayout {
                    Layout.fillWidth: true
                    Layout.margins: Kirigami.Units.smallSpacing
                    Kirigami.SearchField {
                        id: search
                        Layout.fillWidth: true
                        onTextChanged: page.refresh()
                        KeyNavigation.down: listView
                    }
                    QQC2.ToolButton {
                        id: filterButton
                        checkable: true
                        icon.name: "view-filter"
                        text: "Filters"
                        display: QQC2.AbstractButton.IconOnly
                        QQC2.ToolTip.text: "Filters (Ctrl+Shift+F)"
                        QQC2.ToolTip.visible: hovered
                    }
                }
                // While the panel is folded in, a line names the filters that differ.
                QQC2.Label {
                    Layout.fillWidth: true
                    Layout.leftMargin: Kirigami.Units.largeSpacing
                    visible: !filterButton.checked && !page.isDefaultFilter()
                    text: "Filtered"
                    opacity: 0.7
                    font: Kirigami.Theme.smallFont
                }
                Flow {
                    id: filterPanel
                    Layout.fillWidth: true
                    Layout.margins: Kirigami.Units.smallSpacing
                    visible: filterButton.checked
                    spacing: Kirigami.Units.smallSpacing
                    Repeater {
                        model: [["active", "Active"], ["archived", "Archive"], ["trash", "Trash"]]
                        Kirigami.Chip {
                            required property var modelData
                            text: modelData[1]
                            checkable: true
                            closable: false
                            checked: page.filter[modelData[0]]
                            onClicked: {
                                const f = Object.assign({}, page.filter)
                                f[modelData[0]] = !f[modelData[0]]
                                page.setFilter(f)
                            }
                        }
                    }
                    Kirigami.Separator { width: parent.width; visible: (page.view.templates || []).length > 0 }
                    Repeater {
                        model: page.view.templates || []
                        Kirigami.Chip {
                            required property var modelData
                            text: modelData.name
                            checkable: true
                            closable: false
                            checked: page.filter.types.indexOf(modelData.id) >= 0
                            onClicked: page.toggleIn("types", modelData.id)
                        }
                    }
                    Kirigami.Separator { width: parent.width; visible: (page.view.tags || []).length > 0 }
                    Repeater {
                        model: page.view.tags || []
                        Kirigami.Chip {
                            required property var modelData
                            text: modelData.name
                            icon.name: "tag"
                            icon.color: modelData.color
                            checkable: true
                            closable: false
                            checked: page.filter.tags.indexOf(modelData.id) >= 0
                            onClicked: page.toggleIn("tags", modelData.id)
                        }
                    }
                    QQC2.CheckBox {
                        visible: page.filter.tags.length > 1
                        text: "Every chosen tag"
                        checked: page.filter.allTags
                        onToggled: {
                            const f = Object.assign({}, page.filter)
                            f.allTags = checked
                            page.setFilter(f)
                        }
                    }
                    QQC2.Button {
                        visible: !page.isDefaultFilter()
                        text: "Reset"
                        icon.name: "edit-clear"
                        flat: true
                        onClicked: page.setFilter({ active: true, archived: false, trash: false, types: [], tags: [], allTags: true })
                    }
                }
                Kirigami.Separator { Layout.fillWidth: true }
                QQC2.ScrollView {
                    Layout.fillWidth: true
                    Layout.fillHeight: true
                    ListView {
                        id: listView
                        clip: true
                        model: page.list.rows
                        currentIndex: {
                            for (let i = 0; i < page.list.rows.length; i++)
                                if (page.list.rows[i].id === page.selected) return i
                            return -1
                        }
                        delegate: QQC2.ItemDelegate {
                            id: row
                            required property var modelData
                            required property int index
                            width: ListView.view.width
                            highlighted: ListView.isCurrentItem
                            onClicked: page.select(modelData.id)
                            onDoubleClicked: page.editItem()
                            contentItem: ColumnLayout {
                                spacing: 0
                                QQC2.Label { text: row.modelData.title; font.bold: true; elide: Text.ElideRight; Layout.fillWidth: true }
                                QQC2.Label { text: row.modelData.sub; elide: Text.ElideRight; opacity: 0.7; font: Kirigami.Theme.smallFont; Layout.fillWidth: true }
                                TagChips { tags: row.modelData.tags; Layout.fillWidth: true }
                            }
                        }
                        Keys.onReturnPressed: if (currentIndex >= 0) page.select(page.list.rows[currentIndex].id)
                        Kirigami.PlaceholderMessage {
                            id: emptyMessage
                            anchors.centerIn: parent
                            width: parent.width - Kirigami.Units.gridUnit * 2
                            visible: page.list.rows.length === 0
                            readonly property bool searching: search.text.trim() !== "" || !page.isDefaultFilter()
                            readonly property int otherTotal: page.list.other[0] + page.list.other[1] + page.list.other[2]
                            text: searching ? "Nothing found" : "No items"
                            explanation: {
                                if (otherTotal > 0) {
                                    const places = []
                                    if (page.list.other[0] > 0) places.push("active")
                                    if (page.list.other[1] > 0) places.push("in the archive")
                                    if (page.list.other[2] > 0) places.push("in the trash")
                                    return (otherTotal === 1 ? "1 matching item is " : otherTotal + " matching items are ") + places.join(" or ") + "."
                                }
                                return searching ? "No item matches the search and the filters." : "Add one with the New button."
                            }
                            helpfulAction: Kirigami.Action {
                                enabled: emptyMessage.otherTotal > 0
                                text: emptyMessage.otherTotal === 1 ? "Show it" : "Show them"
                                onTriggered: {
                                    const f = Object.assign({}, page.filter)
                                    f.active = f.active || page.list.other[0] > 0
                                    f.archived = f.archived || page.list.other[1] > 0
                                    f.trash = f.trash || page.list.other[2] > 0
                                    page.setFilter(f)
                                }
                            }
                        }
                    }
                }
            }

            // ---- detail
            QQC2.ScrollView {
                QQC2.SplitView.fillWidth: true
                QQC2.SplitView.minimumWidth: Kirigami.Units.gridUnit * 16
                contentWidth: availableWidth
                ItemDetail {
                    width: parent.width
                    item: page.item
                }
            }
        }
    }

    HistoryDialog { id: historyDialog }
}
