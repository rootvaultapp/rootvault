import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import io.github.rootvaultapp.Rootvault

// The camera, until a whole (possibly animated) Rootvault code was read.
Kirigami.Dialog {
    id: dialog
    property string purpose: "request"
    property string intro: ""
    property var done: null
    property var cameras: []
    property string picture: ""
    property string progress: ""
    property string problem: ""
    preferredWidth: Kirigami.Units.gridUnit * 30
    standardButtons: Kirigami.Dialog.Cancel

    // `done(ok, data)` once the code was read.
    function scan(purpose_, title_, intro_, done_) {
        purpose = purpose_
        title = title_
        intro = intro_
        done = done_
        picture = ""
        progress = ""
        problem = ""
        cameras = JSON.parse(Controller.query("cameras", "{}"))
        picker.currentIndex = 0
        open()
        Controller.scanStart(purpose, 0)
    }

    onClosed: Controller.scanStop()

    Connections {
        target: Controller
        enabled: dialog.visible
        function onScanFrame(picture, progress) {
            dialog.picture = picture
            if (progress !== "") {
                dialog.progress = progress
                dialog.problem = ""
            }
        }
        function onScanProblem(text) { dialog.problem = text }
        function onScanDone(ok, json) {
            const f = dialog.done
            dialog.close()
            if (f) f(ok, ok ? JSON.parse(json) : json)
        }
    }

    ColumnLayout {
        spacing: Kirigami.Units.largeSpacing
        QQC2.Label {
            Layout.fillWidth: true
            wrapMode: Text.Wrap
            text: dialog.intro
        }
        QQC2.ComboBox {
            id: picker
            Layout.fillWidth: true
            visible: dialog.cameras.length > 1
            model: dialog.cameras
            onActivated: Controller.scanStart(dialog.purpose, currentIndex)
        }
        Rectangle {
            Layout.fillWidth: true
            Layout.preferredHeight: Kirigami.Units.gridUnit * 16
            color: Kirigami.Theme.alternateBackgroundColor
            radius: Kirigami.Units.cornerRadius
            Image {
                anchors.fill: parent
                anchors.margins: Kirigami.Units.smallSpacing
                fillMode: Image.PreserveAspectFit
                source: dialog.picture
                cache: false
                asynchronous: false
            }
            QQC2.BusyIndicator {
                anchors.centerIn: parent
                visible: dialog.picture === "" && dialog.problem === ""
                running: visible
            }
        }
        QQC2.Label {
            Layout.alignment: Qt.AlignHCenter
            text: dialog.progress !== "" ? dialog.progress : "Hold the code in front of the camera."
            font.bold: true
        }
        Kirigami.InlineMessage {
            Layout.fillWidth: true
            type: Kirigami.MessageType.Warning
            text: dialog.problem
            visible: text !== ""
        }
    }
}
