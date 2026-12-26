import QtQuick

Item {
    id: root

    implicitWidth: 232
    implicitHeight: 46

    property real pointerX: -1000

    // The dock surface and icon tiles stay transparent.
    // Pointer distance drives the classic macOS-style magnification curve.
    HoverHandler {
        id: dockHover
        acceptedDevices: PointerDevice.Mouse

        onPointChanged: root.pointerX = point.position.x
        onHoveredChanged: {
            if (!hovered)
                root.pointerX = -1000
        }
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

                required property int index
                required property var modelData

                width: 34
                height: 34

                readonly property real centerX: iconRow.x + x + width / 2
                readonly property real distance: Math.abs(root.pointerX - centerX)
                readonly property real magnification: root.pointerX < 0
                    ? 1
                    : 1 + 0.65 * Math.max(0, 1 - distance / 88)

                Text {
                    anchors.centerIn: parent
                    text: appIcon.modelData.glyph
                    color: appIcon.modelData.tint
                    font.pixelSize: appIcon.modelData.appId === "terminal" ? 13 : 19
                    font.weight: Font.Medium
                    scale: appIcon.magnification
                    y: (parent.height - height) / 2 - (appIcon.magnification - 1) * 11

                    Behavior on scale {
                        NumberAnimation {
                            duration: 130
                            easing.type: Easing.OutCubic
                        }
                    }

                    Behavior on y {
                        NumberAnimation {
                            duration: 130
                            easing.type: Easing.OutCubic
                        }
                    }
                }
            }
        }
    }
}
