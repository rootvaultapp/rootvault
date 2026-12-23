import QtQuick
import QtQuick.Controls as QQC2
import org.kde.kirigami as Kirigami

// Colored round buttons for the tag palette; one is picked at a time.
Row {
    id: picker
    property string selected: "gray"
    spacing: Kirigami.Units.smallSpacing
    Repeater {
        model: applicationWindow().tagColorNames
        QQC2.AbstractButton {
            required property string modelData
            width: Kirigami.Units.iconSizes.smallMedium
            height: width
            checkable: true
            checked: picker.selected === modelData
            onClicked: picker.selected = modelData
            QQC2.ToolTip.text: modelData
            QQC2.ToolTip.visible: hovered
            background: Rectangle {
                radius: width / 2
                color: applicationWindow().tagColor(parent.modelData)
                border.width: parent.checked ? 3 : 0
                border.color: Kirigami.Theme.textColor
            }
        }
    }
}
