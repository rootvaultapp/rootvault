import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import io.github.rootvaultapp.Rootvault

// Resolve a fork: keep one branch, merge both, or declare the change as not yours.
ReadablePage {
    id: page
    title: "Resolve the fork"
    property var fork: null

    function win() { return applicationWindow() }
    Component.onCompleted: win().call("forkBranches", {}, function(f) {
        if (!f) {
            page.win().pageStack.layers.pop()
            page.win().toast("There is no fork to resolve.")
        }
        page.fork = f
    })

    function resolve(choice, index) {
        const compromised = choice === "compromised"
        win().askSecrets("Resolve the fork", "This writes a new block that every device follows.",
            compromised ? ["Master password", "New master password", "Repeat the new master password"] : ["Master password"],
            "Resolve", compromised, function(v, d) {
                page.win().call("resolveFork", { choice: choice, index: index || 0, password: v[0], new: v[1] || "", repeat: v[2] || "" }, function(msg) {
                    d.finish()
                    page.win().pageStack.layers.pop()
                    page.win().toast(msg)
                }, function(e) { d.fail(e) })
            })
    }

    component Choice: QQC2.ItemDelegate {
        id: c
        property string subtitle: ""
        Layout.fillWidth: true
        contentItem: RowLayout {
            ColumnLayout {
                Layout.fillWidth: true
                spacing: 0
                QQC2.Label { Layout.fillWidth: true; text: c.text; wrapMode: Text.Wrap; textFormat: Text.PlainText }
                QQC2.Label { Layout.fillWidth: true; text: c.subtitle; wrapMode: Text.Wrap; opacity: 0.7; textFormat: Text.PlainText }
            }
            Kirigami.Icon { source: "go-next"; implicitWidth: Kirigami.Units.iconSizes.small; implicitHeight: implicitWidth }
        }
    }

    ColumnLayout {
        visible: page.fork !== null
        Kirigami.ListSectionHeader { Layout.fillWidth: true; text: "Two versions of the device list" }
        QQC2.Label {
            Layout.fillWidth: true
            wrapMode: Text.Wrap
            text: page.fork ? "At block " + page.fork.height + ", two devices changed the devices or the master password at the same time, each without seeing the other. Choose which version continues. The vault stays read-only until then." : ""
        }
        Repeater {
            model: page.fork ? page.fork.branches : []
            Choice {
                required property var modelData
                required property int index
                text: "Keep the version made by " + modelData.author
                subtitle: Qt.formatDateTime(new Date(modelData.time), "yyyy-MM-dd hh:mm") + " · devices: " + modelData.members.join(", ")
                          + (modelData.blocks > 1 ? " · " + modelData.blocks + " changes" : "")
                          + (modelData.member ? "" : "\nThis device is not part of this version.")
                onClicked: page.resolve("keep", index)
            }
        }
        Kirigami.Separator { Layout.fillWidth: true }
        Choice {
            text: "Merge both versions"
            subtitle: "Devices added in either version stay; a device revoked in either version is revoked."
            onClicked: page.resolve("merge")
        }
        Choice {
            text: "I did not make one of these changes"
            subtitle: "Go back to the devices from before the fork and set a new master password. Use this if someone else may know the master password."
            onClicked: page.resolve("compromised")
        }
    }
}
