import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import io.github.rootvaultapp.Rootvault

// The unlock screen. Also shown after every lock.
Kirigami.Page {
    id: page
    title: "Rootvault"
    property bool busy: false
    readonly property string what: applicationWindow().startInfo.unlockLabel || "Unlock secret"

    function submit() {
        if (busy || secretField.text.length === 0)
            return
        busy = true
        error.visible = false
        const secret = secretField.text
        secretField.text = ""
        applicationWindow().call("unlock", { secret: secret }, function(r) {
            busy = false
            if (r.offer)
                applicationWindow().offer(r.offer)
            applicationWindow().route(r.vaults, r.start)
        }, function(e) {
            busy = false
            error.text = e
            error.visible = true
            secretField.forceActiveFocus()
        })
    }

    Connections {
        target: Controller
        function onLocked() { page.busy = false }
    }

    ColumnLayout {
        anchors.centerIn: parent
        width: Math.min(parent.width - Kirigami.Units.gridUnit * 2, Kirigami.Units.gridUnit * 22)
        spacing: Kirigami.Units.largeSpacing

        Kirigami.Icon {
            source: "io.github.rootvaultapp.Rootvault"
            Layout.alignment: Qt.AlignHCenter
            implicitWidth: Kirigami.Units.iconSizes.enormous
            implicitHeight: implicitWidth
        }
        Kirigami.Heading {
            text: "Rootvault is locked"
            Layout.alignment: Qt.AlignHCenter
        }
        QQC2.Label {
            text: applicationWindow().startInfo.tpmBound ? "The keystore is bound to this device's TPM." : "Unlock Rootvault on this device."
            Layout.alignment: Qt.AlignHCenter
            wrapMode: Text.Wrap
        }
        Kirigami.PasswordField {
            id: secretField
            Layout.fillWidth: true
            placeholderText: page.what
            enabled: !page.busy
            onAccepted: page.submit()
            Component.onCompleted: forceActiveFocus()
        }
        Kirigami.InlineMessage {
            id: error
            Layout.fillWidth: true
            type: Kirigami.MessageType.Error
            visible: false
        }
        RowLayout {
            Layout.alignment: Qt.AlignHCenter
            QQC2.BusyIndicator { running: page.busy; visible: page.busy }
            QQC2.Button {
                text: "Unlock"
                icon.name: "unlock"
                enabled: !page.busy
                highlighted: true
                onClicked: page.submit()
            }
        }
    }
}
