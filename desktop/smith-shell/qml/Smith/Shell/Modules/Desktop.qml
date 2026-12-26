import QtQuick
import Quickshell
import Quickshell.Wayland

PanelWindow {
    id: root

    required property var modelData

    screen: modelData
    color: "#101319"
    focusable: false

    anchors {
        top: true
        right: true
        bottom: true
        left: true
    }

    WlrLayershell.layer: WlrLayer.Background
    WlrLayershell.keyboardFocus: WlrKeyboardFocus.None

    Image {
        id: wallpaper

        anchors.fill: parent
        source: Quickshell.shellDir + "/../../assets/wallpapers/nature/nature.jpg"
        fillMode: Image.PreserveAspectCrop
        asynchronous: true
        cache: true
        mipmap: true
        smooth: true
    }
}
