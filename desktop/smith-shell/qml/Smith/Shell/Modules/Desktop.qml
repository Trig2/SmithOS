import QtQuick
import "DesktopSurface.qml"

Window {
    id: root

    required property var modelData

    screen: modelData
    visible: true
    visibility: Window.FullScreen
    color: "#101319"
    flags: Qt.FramelessWindowHint

    DesktopSurface {
        anchors.fill: parent
    }
}
