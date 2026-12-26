import QtQuick

Window {
    id: root

    required property var modelData

    // User preference; the Settings UI will expose this option.
    // Supported values: "autoHide" and "alwaysVisible".
    property string bottomBarVisibilityMode: "autoHide"
    property bool smithPanelOpen: false

    screen: modelData
    visible: true
    visibility: Window.FullScreen
    color: "#101319"
    flags: Qt.FramelessWindowHint

    DesktopSurface {
        id: desktopSurface
        anchors.fill: parent
    }

    BottomBar {
        visibilityMode: root.bottomBarVisibilityMode
        onSmithClicked: root.smithPanelOpen = !root.smithPanelOpen
    }

    SmithPanel {
        opened: root.smithPanelOpen
        backgroundSource: desktopSurface.wallpaperItem
    }
}
