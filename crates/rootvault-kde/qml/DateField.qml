import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami

// A date, typed in the format of the region or picked from a calendar. `edited` gives the
// value to store: YYYY-MM-DD, or the text as it is when it is no date.
RowLayout {
    id: field
    property string initial: ""
    signal edited(string value)
    signal accepted()

    function win() { return applicationWindow() }

    // The text is not bound to the stored value: that would rewrite it while the user types.
    Component.onCompleted: line.text = win().showDate(initial)

    function pick(year, month, day) {
        const pad = function(n, width) { return String(n).padStart(width, "0") }
        const value = pad(year, 4) + "-" + pad(month + 1, 2) + "-" + pad(day, 2)
        line.text = win().showDate(value)
        edited(value)
        calendar.close()
        line.forceActiveFocus()
    }

    QQC2.TextField {
        id: line
        readonly property string date: field.win().parseDate(text)
        Layout.fillWidth: true
        placeholderText: field.win().dateHint
        onTextEdited: field.edited(date || text)
        onAccepted: field.accepted()
        // "4.12.26" becomes "04.12.2026" once the user goes on.
        onEditingFinished: if (date) text = field.win().showDate(date)
    }
    QQC2.Label {
        visible: field.win().isOddDate(line.text)
        text: "Not a date"
        color: Kirigami.Theme.neutralTextColor
        font: Kirigami.Theme.smallFont
        QQC2.ToolTip.text: "Saved as text. Watchtower cannot tell when it expires."
        QQC2.ToolTip.visible: noteHover.hovered
        HoverHandler { id: noteHover }
    }
    QQC2.ToolButton {
        icon.name: "view-calendar"
        text: "Pick a date"
        display: QQC2.AbstractButton.IconOnly
        QQC2.ToolTip.text: text
        QQC2.ToolTip.visible: hovered && !calendar.visible
        onClicked: calendar.visible ? calendar.close() : calendar.open()

        QQC2.Popup {
            id: calendar
            x: parent.width - width
            y: parent.height
            // Above the button when there is no room below it.
            margins: Kirigami.Units.smallSpacing
            closePolicy: QQC2.Popup.CloseOnEscape | QQC2.Popup.CloseOnPressOutsideParent
            focus: true
            property int month: 0
            property int year: 2000
            property var chosen: null

            onAboutToShow: {
                const p = line.date.split("-").map(Number)
                chosen = line.date ? { year: p[0], month: p[1] - 1, day: p[2] } : null
                const now = new Date()
                month = chosen ? chosen.month : now.getMonth()
                year = chosen ? chosen.year : now.getFullYear()
            }
            function turn(months) {
                const n = year * 12 + month + months
                if (n < 12 || n >= 120000)
                    return
                year = Math.floor(n / 12)
                month = n % 12
            }

            component Turn: QQC2.ToolButton {
                property int by: 0
                display: QQC2.AbstractButton.IconOnly
                autoRepeat: true
                onClicked: calendar.turn(by)
            }

            ColumnLayout {
                RowLayout {
                    Turn { icon.name: "go-previous-skip"; text: "Previous year"; by: -12 }
                    Turn { icon.name: "go-previous"; text: "Previous month"; by: -1 }
                    Kirigami.Heading {
                        Layout.fillWidth: true
                        level: 4
                        horizontalAlignment: Text.AlignHCenter
                        text: Qt.locale().standaloneMonthName(calendar.month) + " " + calendar.year
                    }
                    Turn { icon.name: "go-next"; text: "Next month"; by: 1 }
                    Turn { icon.name: "go-next-skip"; text: "Next year"; by: 12 }
                }
                QQC2.DayOfWeekRow {
                    Layout.fillWidth: true
                    locale: Qt.locale()
                    delegate: QQC2.Label {
                        required property string shortName
                        text: shortName
                        opacity: 0.7
                        horizontalAlignment: Text.AlignHCenter
                    }
                }
                QQC2.MonthGrid {
                    Layout.fillWidth: true
                    locale: Qt.locale()
                    month: calendar.month
                    year: calendar.year
                    spacing: 0
                    delegate: QQC2.AbstractButton {
                        id: dayButton
                        required property var model
                        readonly property bool chosen: calendar.chosen !== null && model.day === calendar.chosen.day && model.month === calendar.chosen.month && model.year === calendar.chosen.year
                        implicitWidth: Kirigami.Units.gridUnit * 2
                        implicitHeight: Kirigami.Units.gridUnit * 2
                        focusPolicy: Qt.StrongFocus
                        hoverEnabled: true
                        text: model.day
                        contentItem: QQC2.Label {
                            text: dayButton.text
                            horizontalAlignment: Text.AlignHCenter
                            verticalAlignment: Text.AlignVCenter
                            opacity: dayButton.model.month === calendar.month ? 1 : 0.4
                            font.bold: dayButton.model.today
                            color: dayButton.chosen ? Kirigami.Theme.highlightedTextColor : Kirigami.Theme.textColor
                        }
                        background: Rectangle {
                            radius: Kirigami.Units.cornerRadius
                            color: dayButton.chosen ? Kirigami.Theme.highlightColor
                                : dayButton.hovered ? Kirigami.ColorUtils.linearInterpolation(Kirigami.Theme.backgroundColor, Kirigami.Theme.highlightColor, 0.3)
                                : "transparent"
                            border.width: dayButton.visualFocus || dayButton.model.today ? 1 : 0
                            border.color: dayButton.visualFocus ? Kirigami.Theme.focusColor : Kirigami.Theme.disabledTextColor
                        }
                        Accessible.role: Accessible.Button
                        Accessible.name: model.day + " " + Qt.locale().monthName(model.month) + " " + model.year
                        onClicked: field.pick(model.year, model.month, model.day)
                    }
                }
            }
        }
    }
}
