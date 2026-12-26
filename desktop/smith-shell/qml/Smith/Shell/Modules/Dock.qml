import QtQuick

Item {
    id: root

    implicitWidth: 286
    implicitHeight: 58

    Rectangle {
        anchors.fill: parent
        radius: 20
        color: "#9C111C25"
        border.width: 1
        border.color: "#3DDAE9E5"

        Rectangle {
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.top: parent.top
            anchors.margins: 1
            height: 1
            radius: 1
            color: "#35FFFFFF"
        }
    }

    Row {
        anchors.centerIn: parent
        spacing: 7

        Repeater {
            model: [
                { appId: "files", glyph: "▤", tint: "#9BCDBB" },
                { appId: "browser", glyph: "◎", tint: "#9ABCE2" },
                { appId: "terminal", glyph: ">_", tint: "#C9B8E8" },
                { appId: "settings", glyph: "⚙", tint: "#D0D8DC" },
                { appId: "applications", glyph: "▦", tint: "#E9C994" }
            ]

            delegate: Rectangle {
                id: appIcon

                required property var modelData

                width: 42
                height: 42
                radius: 13
                color: iconMouse.containsMouse ? "#394954" : "#202C36"
                border.width: 1
                border.color: iconMouse.containsMouse ? "#6688A99A" : "#273C4850"

                Behavior on color {
                    ColorAnimation { duration: 120 }
                }

                Text {
                    anchors.centerIn: parent
                    text: appIcon.modelData.glyph
                    color: appIcon.modelData.tint
                    font.pixelSize: appIcon.modelData.appId === "terminal" ? 14 : 19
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
