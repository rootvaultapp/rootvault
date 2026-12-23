import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import io.github.rootvaultapp.Rootvault

// Sub-vault links: every device of this vault can add itself to a linked vault.
ReadablePage {
    id: page
    title: "Sub-vaults"
    property var info: ({ name: "", device: "", links: [], others: [], readOnly: true })

    function win() { return applicationWindow() }
    function load() { info = JSON.parse(Controller.query("links", "{}")) || info }
    Component.onCompleted: load()
    Connections {
        target: Controller
        function onRevisionChanged() { page.load() }
    }

    ColumnLayout {
        spacing: Kirigami.Units.smallSpacing
        Kirigami.ListSectionHeader { Layout.fillWidth: true; text: "Linked sub-vaults" }
        QQC2.Label {
            Layout.fillWidth: true
            wrapMode: Text.Wrap
            opacity: 0.7
            text: "Every device of “" + page.info.name + "” can add itself to these vaults without pairing. A sub-vault holds nothing about this vault; its device list shows the link as one more device."
        }
        QQC2.Label {
            visible: page.info.links.length === 0
            Layout.leftMargin: Kirigami.Units.largeSpacing
            text: "No links yet. Link another vault of this device below."
        }
        Repeater {
            model: page.info.links
            RowLayout {
                id: link
                required property var modelData
                Layout.fillWidth: true
                Layout.leftMargin: Kirigami.Units.largeSpacing
                ColumnLayout {
                    Layout.fillWidth: true
                    spacing: 0
                    QQC2.Label { text: link.modelData.name; textFormat: Text.PlainText }
                    QQC2.Label {
                        text: link.modelData.store + "\n" + (link.modelData.here ? "On this device" : "Not on this device")
                        opacity: 0.7
                        font: Kirigami.Theme.smallFont
                        textFormat: Text.PlainText
                    }
                }
                QQC2.Button {
                    visible: !link.modelData.here && !page.info.readOnly
                    text: "Add this device"
                    onClicked: page.win().confirm("Add this device to “" + link.modelData.name + "”?",
                        "This device joins “" + link.modelData.name + "” as “" + page.info.device + "” through the link; no pairing code is needed.",
                        "Add", false, function(yes) {
                            if (yes) page.win().call("openLink", { id: link.modelData.id, device: page.info.device }, function(msg) { page.win().toast(msg) },
                                function(e) { page.win().message("Could not add this device", e) })
                        })
                }
                QQC2.ToolButton {
                    visible: !page.info.readOnly
                    icon.name: "edit-delete"
                    text: "Remove this link"
                    display: QQC2.AbstractButton.IconOnly
                    QQC2.ToolTip.text: text
                    QQC2.ToolTip.visible: hovered
                    onClicked: page.win().confirm("Remove the link to “" + link.modelData.name + "”?",
                        "The link's device stays a member of the sub-vault until you remove it there (Devices).", "Remove", true, function(yes) {
                            if (yes) page.win().call("removeLink", { id: link.modelData.id }, function(msg) { page.win().toast(msg) })
                        })
                }
            }
        }

        Kirigami.ListSectionHeader { Layout.fillWidth: true; text: "Link another vault"; visible: !page.info.readOnly }
        QQC2.Label {
            Layout.fillWidth: true
            wrapMode: Text.Wrap
            opacity: 0.7
            visible: !page.info.readOnly
            text: page.info.others.length === 0 ? "No other vault on this device. Create or join the sub-vault first (Switch vault → Add)."
                : "Needs that vault's master password once; it adds a device named “Linked access” to it."
        }
        Repeater {
            model: page.info.readOnly ? [] : page.info.others
            QQC2.ItemDelegate {
                id: other
                required property var modelData
                Layout.fillWidth: true
                text: "Link “" + modelData.name + "”…"
                icon.name: "link"
                onClicked: page.win().askSecrets("Link a sub-vault", "Enter the master password of “" + other.modelData.name + "”. This device signs one block in that vault.",
                    ["Master password"], "Link", false, function(v, d) {
                        page.win().call("createLink", { localId: other.modelData.localId, password: v[0] }, function(msg) {
                            d.finish()
                            page.win().toast(msg)
                        }, function(e) { d.fail(e) })
                    })
            }
        }
    }
}
