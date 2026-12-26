import QtQuick

Item {
    id: root

    implicitWidth: 392
    implicitHeight: 72

    Rectangle {
        anchors.fill: parent
        radius: 24
        color: "#D416202B"
        border.width: 1
        border.color: "#30D9F5E8"
    }

    Row {
        anchors.centerIn: parent
        spacing: 10

        Repeater {
            model: [
                { appId: "files", glyph: "▤", tint: "#8DBEAE" },
                { appId: "browser", glyph: "◎", tint: "#8CAFD7" },
                { appId: "terminal", glyph: ">_", tint: "#C6B3E8" },
                { appId: "settings", glyph: "⚙", tint: "#C5CDD3" },
                { appId: "applications", glyph: "▦", tint: "#E5C58F" }
            ]

            delegate: Rectangle {
                id: appIcon

                required property var modelData

                width: 50
                height: 50
                radius: 16
                anchors.verticalCenter: parent ? parent.verticalCenter : undefined
                color: iconMouse.containsMouse ? "#34414C" : "#202B35"
                border.width: 1
                border.color: iconMouse.containsMouse ? "#6489A9A0" : "#263A4650"

                Text {
                    anchors.centerIn: parent
                    text: appIcon.modelData.glyph
                    color: appIcon.modelData.tint
                    font.pixelSize: appIcon.modelData.appId === "terminal" ? 16 : 22
                    font.weight: Font.Medium
                }

                Rectangle {
                    width: 4
                    height: 4
                    radius: 2
                    color: "#83DCC7"
                    anchors.horizontalCenter: parent.horizontalCenter
                    anchors.bottom: parent.bottom
                    anchors.bottomMargin: 4
                    opacity: 0
                }

                MouseArea {
                    id: iconMouse
                    anchors.fill: parent
                    hoverEnabled: true
                    cursorShape: Qt.PointingHandCursor
                }
            }
        }
    }
}
