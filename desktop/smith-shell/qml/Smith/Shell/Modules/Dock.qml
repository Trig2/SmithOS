import QtQuick

Item {
    id: root

    implicitWidth: 232
    implicitHeight: 46

    property real pointerX: -1000

    // Track the pointer across the entire transparent dock area.
    // No buttons are accepted, so this does not consume clicks.
    MouseArea {
        anchors.fill: parent
        hoverEnabled: true
        acceptedButtons: Qt.NoButton
        onEntered: root.pointerX = mouseX
        onPositionChanged: root.pointerX = mouseX
        onExited: root.pointerX = -1000
    }

    Row {
        id: iconRow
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

            delegate: Item {
                id: appIcon

                required property var modelData

                width: 34
                height: 34

                readonly property real centerX: iconRow.x + x + width / 2
                readonly property real distance: Math.abs(root.pointerX - centerX)
                readonly property real magnification: root.pointerX < 0
                    ? 1
                    : 1 + 0.8 * Math.max(0, 1 - distance / 92)

                Text {
                    id: glyph

                    anchors.fill: parent
                    horizontalAlignment: Text.AlignHCenter
                    verticalAlignment: Text.AlignVCenter
                    text: appIcon.modelData.glyph
                    color: appIcon.modelData.tint
                    font.pixelSize: appIcon.modelData.appId === "terminal" ? 13 : 19
                    font.weight: Font.Medium
                    transformOrigin: Item.Bottom
                    scale: appIcon.magnification

                    Behavior on scale {
                        NumberAnimation {
                            duration: 120
                            easing.type: Easing.OutCubic
                        }
                    }
                }
            }
        }
    }
}
