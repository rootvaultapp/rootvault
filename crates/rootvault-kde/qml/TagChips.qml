import QtQuick
import org.kde.kirigami as Kirigami

// Tag names on small colored backgrounds.
Flow {
    property var tags: []
    spacing: Kirigami.Units.smallSpacing
    visible: tags.length > 0
    Repeater {
        model: parent.tags
        TagChip {
            required property var modelData
            name: modelData.name
            tagColor: modelData.color
        }
    }
}
