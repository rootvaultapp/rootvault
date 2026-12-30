import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import io.github.rootvaultapp.Rootvault

// Watchtower: weak, reused, old and breached passwords and other findings.
ReadablePage {
    id: page
    title: "Watchtower"
    property var info: ({ groups: [], items: 0, passwords: 0, checked: false, empty: true })
    property bool checking: false

    function win() { return applicationWindow() }
    function load() { info = JSON.parse(Controller.query("audit", "{}")) }
    Component.onCompleted: load()
    Connections {
        target: Controller
        function onRevisionChanged() { page.load() }
    }

    function breachCheck() {
        win().confirm("Check for data breaches?",
            "Rootvault asks Have I Been Pwned about " + info.passwords + " password(s). It sends only the first 5 characters of each password's SHA-1 hash and compares the answers on this device.",
            "Check", false, function(yes) {
                if (!yes) return
                page.checking = true
                page.win().call("breachCheck", {}, function(msg) {
                    page.checking = false
                    page.load()
                    page.win().toast(msg)
                }, function(e) {
                    page.checking = false
                    page.win().message("The breach check failed", e)
                })
            })
    }

    actions: [
        Kirigami.Action {
            text: page.checking ? "Checking…" : (page.info.checked ? "Check again" : "Check for data breaches…")
            icon.name: "network-connect"
            enabled: !page.checking
            onTriggered: page.breachCheck()
        }
    ]

    ColumnLayout {
        spacing: Kirigami.Units.largeSpacing
        QQC2.Label {
            Layout.fillWidth: true
            wrapMode: Text.Wrap
            text: page.info.items + " item(s) and " + page.info.passwords + " password(s) checked on this device. "
                  + (page.info.empty ? "Nothing to report." : "Select a finding to open the item.")
        }
        QQC2.Label {
            Layout.fillWidth: true
            wrapMode: Text.Wrap
            opacity: 0.7
            text: page.info.checked ? "Data breaches: checked in this session (Have I Been Pwned)."
                : "The breach check is online, with Have I Been Pwned: only the first 5 characters of each password's SHA-1 hash leave this device."
        }
        Repeater {
            model: page.info.groups
            ColumnLayout {
                id: group
                required property var modelData
                Layout.fillWidth: true
                spacing: 0
                Kirigami.ListSectionHeader { Layout.fillWidth: true; text: group.modelData.title }
                QQC2.Label {
                    Layout.fillWidth: true
                    leftPadding: Kirigami.Units.largeSpacing
                    wrapMode: Text.Wrap
                    opacity: 0.7
                    text: group.modelData.advice
                }
                Repeater {
                    model: group.modelData.findings
                    QQC2.ItemDelegate {
                        id: finding
                        required property var modelData
                        Layout.fillWidth: true
                        onClicked: {
                            const vault = page.win().pageStack.get(0)
                            page.win().pageStack.layers.pop()
                            if (vault && vault.select) vault.select(finding.modelData.item)
                        }
                        contentItem: RowLayout {
                            ColumnLayout {
                                Layout.fillWidth: true
                                spacing: 0
                                QQC2.Label { Layout.fillWidth: true; text: finding.modelData.title; elide: Text.ElideRight; textFormat: Text.PlainText }
                                QQC2.Label { Layout.fillWidth: true; text: finding.modelData.dated ? page.win().datesIn(finding.modelData.detail) : finding.modelData.detail; wrapMode: Text.Wrap; opacity: 0.7; textFormat: Text.PlainText }
                            }
                            Kirigami.Icon { source: "go-next"; implicitWidth: Kirigami.Units.iconSizes.small; implicitHeight: implicitWidth }
                        }
                    }
                }
            }
        }
    }
}
