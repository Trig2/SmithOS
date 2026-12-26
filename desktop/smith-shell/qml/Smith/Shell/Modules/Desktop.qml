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

    SmithPanel {
        opened: root.smithPanelOpen
        backgroundSource: desktopSurface.wallpaperItem
        z: 200
    }

    // Keep the original bottom bar above the panel's dismiss layer.
    // This preserves one SMITH button and lets it toggle the panel reliably.
    BottomBar {
        visibilityMode: root.bottomBarVisibilityMode
        z: 300
        onSmithClicked: root.smithPanelOpen = !root.smithPanelOpen
    }
}
