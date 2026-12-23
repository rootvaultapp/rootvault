import QtQuick
import org.kde.kirigami as Kirigami

// A scrollable page whose content keeps a readable width: in a wide window it stays in a
// centered column instead of stretching its lines from edge to edge.
//
// The side padding does this for laid-out content. A ListView ignores the padding, so its
// delegates take `columnWidth` and center themselves.
Kirigami.ScrollablePage {
    id: page
    property real maxContentWidth: Kirigami.Units.gridUnit * 36
    readonly property real sideSpace: Math.max(0, (width - maxContentWidth) / 2)
    readonly property real columnWidth: width - 2 * sideSpace

    leftPadding: Math.max(Kirigami.Units.gridUnit, sideSpace)
    rightPadding: leftPadding
}
