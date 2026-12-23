import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import io.github.rootvaultapp.Rootvault

// The vaults on this device.
ReadablePage {
    id: page
    title: "Vaults"
    property var vaults: []

    actions: [
        Kirigami.Action {
            text: "Add a vault"
            icon.name: "list-add"
            onTriggered: applicationWindow().showPage("AddVaultPage.qml", { setup: false, back: true })
        },
        Kirigami.Action {
            text: "Lock"
            icon.name: "system-lock-screen"
            shortcut: "Ctrl+L"
            onTriggered: Controller.lock()
        }
    ]

    ListView {
        model: page.vaults
        delegate: QQC2.ItemDelegate {
            id: row
            required property var modelData
            width: page.columnWidth
            anchors.horizontalCenter: parent?.horizontalCenter
            enabled: true
            onClicked: if (!modelData.error) applicationWindow().openVault(modelData.id)
            contentItem: RowLayout {
                spacing: Kirigami.Units.largeSpacing
                Kirigami.Icon {
                    source: row.modelData.error ? "dialog-error" : "folder-locked"
                    implicitWidth: Kirigami.Units.iconSizes.medium
                    implicitHeight: implicitWidth
                }
                ColumnLayout {
                    Layout.fillWidth: true
                    spacing: 0
                    QQC2.Label { text: row.modelData.title; Layout.fillWidth: true; elide: Text.ElideRight }
                    QQC2.Label {
                        text: row.modelData.subtitle
                        Layout.fillWidth: true
                        elide: Text.ElideMiddle
                        opacity: 0.7
                        color: row.modelData.error ? Kirigami.Theme.negativeTextColor : Kirigami.Theme.textColor
                    }
                }
                QQC2.ToolButton {
                    icon.name: "edit-delete-remove"
                    text: "Remove from this device"
                    display: QQC2.AbstractButton.IconOnly
                    QQC2.ToolTip.text: text
                    QQC2.ToolTip.visible: hovered
                    onClicked: {
                        const v = row.modelData
                        applicationWindow().confirm("Remove “" + v.name + "” from this device?",
                            "The vault and its other devices are not changed. To use it here again, pair this device again.",
                            "Remove", true, function(yes) {
                                if (!yes)
                                    return
                                applicationWindow().call("removeVault", { id: v.id }, function(list) {
                                    applicationWindow().toast("Removed from this device.")
                                    page.vaults = list
                                })
                            })
                    }
                }
            }
        }
        Kirigami.PlaceholderMessage {
            anchors.centerIn: parent
            visible: page.vaults.length === 0
            text: "No vault yet."
        }
    }
}
