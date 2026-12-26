import QtQuick
import Quickshell

Item {
    id: root

    Image {
        anchors.fill: parent
        source: Quickshell.shellDir + "/../../assets/wallpapers/nature/nature.jpg"
        fillMode: Image.PreserveAspectCrop
        asynchronous: true
        cache: true
        mipmap: true
        smooth: true
    }
}
