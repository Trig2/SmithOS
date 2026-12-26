import QtQuick

Item {
    id: root

    implicitWidth: 232
    implicitHeight: 46

    Rectangle {
        anchors.fill: parent
        radius: 16
        color: "#C8141D26"
        border.width: 1
        border.color: "#35DCE8E5"
    }

    Row {
        anchors.centerIn: parent
        spacing: 5

        Repeater {
            model: [
                { appId: "files", glyph: "▤", tint: "#B9DCCF" },
                { appId: "browser", glyph: "◎", tint: "#B9CDE8" },
                { appId: "terminal", glyph: ">_", tint: "#D1C2EA" },
                { appId: "settings", glyph: "⚙", tint: "#D4DADD" },
                { appId: "applications", glyph: "▦", tint: "#E8D2AD" }
            ]

            delegate: Rectangle {
                id: appIcon

                required property var modelData

                width: 34
                height: 34
                radius: 11
                color: iconMouse.containsMouse ? "#35434D" : "transparent"

                Behavior on color {
                    ColorAnimation { duration: 110 }
                }

                Text {
                    anchors.centerIn: parent
                    text: appIcon.modelData.glyph
                    color: appIcon.modelData.tint
                    font.pixelSize: appIcon.modelData.appId === "terminal" ? 12 : 17
                    font.weight: Font.Medium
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
