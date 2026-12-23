import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami

// A pairing code: the 3×3 emoji grid and the 15-letter backup string.
ColumnLayout {
    property var code: null
    spacing: Kirigami.Units.smallSpacing
    Repeater {
        model: parent.code ? parent.code.grid : []
        QQC2.Label {
            required property string modelData
            text: modelData
            font.pointSize: Kirigami.Theme.defaultFont.pointSize * 2.5
            Layout.alignment: Qt.AlignHCenter
        }
    }
    QQC2.Label {
        text: parent.code ? parent.code.letters : "(code unavailable)"
        font.family: "monospace"
        Layout.alignment: Qt.AlignHCenter
        textFormat: Text.PlainText
    }
}
