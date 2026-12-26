import QtQuick
import Quickshell
import "."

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
        spacing: 10

        Repeater {
            model: [
                {
                    appId: "files",
                    label: "Files",
                    icon: "org.gnome.Nautilus",
                    fallback: "system-file-manager"
                },
                {
                    appId: "browser",
                    label: "Firefox",
                    icon: "firefox",
                    fallback: "web-browser"
                },
                {
                    appId: "terminal",
                    label: "Terminal",
                    icon: "utilities-terminal",
                    fallback: "terminal"
                },
                {
                    appId: "settings",
                    label: "Settings",
                    icon: "org.gnome.Settings",
                    fallback: "preferences-system"
                },
                {
                    appId: "applications",
                    label: "Applications",
                    icon: "view-app-grid-symbolic",
                    fallback: "applications-all"
                }
            ]

            delegate: Item {
                id: appIcon

                required property var modelData

                width: 34
                height: 34

                property bool hovered: false

                readonly property real centerX: iconRow.x + x + width / 2
                readonly property real distance: Math.abs(root.pointerX - centerX)
                readonly property real magnification: root.pointerX < 0
                    ? 1
                    : 1 + 0.8 * Math.max(0, 1 - distance / 92)

                Image {
                    anchors.centerIn: parent
                    width: 27
                    height: 27
                    source: Quickshell.iconPath(
                        appIcon.modelData.icon,
                        appIcon.modelData.fallback
                    )
                    sourceSize.width: 64
                    sourceSize.height: 64
                    fillMode: Image.PreserveAspectFit
                    smooth: true
                    mipmap: true
                    scale: appIcon.magnification

                    Behavior on scale {
                        NumberAnimation {
                            duration: 120
                            easing.type: Easing.OutCubic
                        }
                    }
                }

                MouseArea {
                    anchors.fill: parent
                    hoverEnabled: true
                    acceptedButtons: Qt.NoButton
                    onEntered: appIcon.hovered = true
                    onExited: appIcon.hovered = false
                }

                Tooltip {
                    text: appIcon.modelData.label
                    position: "top"
                    tooltipHeight: 32
                    offset: 9
                    hovered: appIcon.hovered
                }
            }
        }
    }
}
