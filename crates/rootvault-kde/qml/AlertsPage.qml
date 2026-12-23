import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import io.github.rootvaultapp.Rootvault

// Security alerts: dismiss them, or resolve a forked membership history.
ReadablePage {
    id: page
    title: "Security alerts"
    property var alerts: []

    function win() { return applicationWindow() }
    function load() { alerts = JSON.parse(Controller.query("alerts", "{}")) || [] }
    Component.onCompleted: load()
    Connections {
        target: Controller
        function onRevisionChanged() { page.load() }
    }

    function dismiss(a) {
        if (a.fork) {
            win().pageStack.layers.push(Qt.resolvedUrl("ForkPage.qml"))
            return
        }
        const body = a.rollback
            ? "Dismiss it only if you know why files are missing (for example a restored backup of the folder). This device then uploads again what it still has."
            : "The alert is removed from the list."
        win().confirm("Dismiss this alert?", body, "Dismiss", a.rollback, function(yes) {
            if (yes) page.win().call("dismissAlert", { id: a.id })
        })
    }

    ListView {
        id: list
        model: page.alerts
        Kirigami.PlaceholderMessage {
            anchors.centerIn: parent
            width: parent.width - Kirigami.Units.gridUnit * 4
            visible: list.count === 0
            icon.name: "security-high"
            text: "No security alerts"
            explanation: "Rootvault checks the vault folder on every sync."
        }
        delegate: QQC2.ItemDelegate {
            id: row
            required property var modelData
            width: page.columnWidth
            anchors.horizontalCenter: parent?.horizontalCenter
            hoverEnabled: false
            contentItem: RowLayout {
                ColumnLayout {
                    Layout.fillWidth: true
                    spacing: 0
                    QQC2.Label { Layout.fillWidth: true; text: row.modelData.title; font.bold: true; wrapMode: Text.Wrap }
                    QQC2.Label { Layout.fillWidth: true; text: row.modelData.message; wrapMode: Text.Wrap; textFormat: Text.PlainText }
                    QQC2.Label { text: Qt.formatDateTime(new Date(row.modelData.time), "yyyy-MM-dd hh:mm"); opacity: 0.7; font: Kirigami.Theme.smallFont }
                }
                QQC2.Button {
                    text: row.modelData.fork ? "Resolve…" : "Dismiss"
                    onClicked: page.dismiss(row.modelData)
                }
            }
        }
    }
}
