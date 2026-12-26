import QtQuick

Window {
    id: root

    required property var modelData

    // User preference; the Settings UI will expose this option.
    // Supported values: "autoHide" and "alwaysVisible".
    property string bottomBarVisibilityMode: "autoHide"

    screen: modelData
    visible: true
    visibility: Window.FullScreen
    color: "#101319"
    flags: Qt.FramelessWindowHint

    DesktopSurface {
        anchors.fill: parent
    }

    BottomBar {
        visibilityMode: root.bottomBarVisibilityMode
    }
}
