import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami

// Animated QR codes: one frame after the other, with "Part i of n". Always black on
// white, also in a dark color scheme: scanners expect dark modules on light ground.
ColumnLayout {
    id: view
    // [{width, rows: ["0101…"]}], from Rust.
    property var frames: []
    property int shown: 0
    property int side: Kirigami.Units.gridUnit * 17
    spacing: Kirigami.Units.smallSpacing

    onFramesChanged: {
        shown = 0
        canvas.requestPaint()
    }

    Timer {
        // The phone shows its parts at the same pace.
        interval: 350
        repeat: true
        running: view.frames.length > 1 && view.visible
        onTriggered: {
            view.shown = (view.shown + 1) % view.frames.length
            canvas.requestPaint()
        }
    }

    Canvas {
        id: canvas
        Layout.alignment: Qt.AlignHCenter
        Layout.preferredWidth: view.side
        Layout.preferredHeight: view.side
        onPaint: {
            const ctx = getContext("2d")
            ctx.fillStyle = "white"
            ctx.fillRect(0, 0, width, height)
            const m = view.frames[view.shown]
            if (!m) return
            // Quiet zone of 4 modules (ISO/IEC 18004); whole pixels per module.
            const n = m.width + 8
            const px = Math.max(1, Math.floor(Math.min(width, height) / n))
            const x0 = Math.floor((width - px * n) / 2) + 4 * px
            const y0 = Math.floor((height - px * n) / 2) + 4 * px
            ctx.fillStyle = "black"
            for (let y = 0; y < m.rows.length; y++) {
                const row = m.rows[y]
                for (let x = 0; x < row.length; x++)
                    if (row.charCodeAt(x) === 49)
                        ctx.fillRect(x0 + x * px, y0 + y * px, px, px)
            }
        }
    }
    QQC2.Label {
        Layout.alignment: Qt.AlignHCenter
        visible: view.frames.length > 1
        text: "Part " + (view.shown + 1) + " of " + view.frames.length
        opacity: 0.7
        font.features: { "tnum": 1 }
    }
}
