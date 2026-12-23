import QtQuick
import QtQuick.Controls as QQC2
import org.kde.kirigami as Kirigami

// A tag name on a small colored background.
Rectangle {
    property string name: ""
    property string tagColor: ""
    radius: height / 2
    color: applicationWindow().tagColor(tagColor)
    implicitHeight: label.implicitHeight + Kirigami.Units.smallSpacing
    implicitWidth: label.implicitWidth + Kirigami.Units.largeSpacing * 2
    QQC2.Label {
        id: label
        anchors.centerIn: parent
        text: parent.name
        font: Kirigami.Theme.smallFont
        // Light text on dark tag colors, dark on light ones.
        color: Qt.color(parent.color).hslLightness > 0.6 ? "black" : "white"
    }
}
