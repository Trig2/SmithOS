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
        onDismissed: root.smithPanelOpen = false
    }

    BottomBar {
        visibilityMode: root.bottomBarVisibilityMode

        // The open panel's full-screen dismiss layer sits above the bar.
        // Clicking outside the panel dismisses it; the bar becomes available
        // again after the panel closes.
        z: root.smithPanelOpen ? 100 : 300

        // This button only opens the panel. It is covered while the panel is open.
        onSmithClicked: root.smithPanelOpen = true
    }
}
