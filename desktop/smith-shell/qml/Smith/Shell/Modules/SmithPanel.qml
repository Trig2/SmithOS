import QtQuick
import QtQuick.Effects

Item {
    id: root

    property bool opened: false
    property Item backgroundSource: null

    signal dismissed()

    anchors.fill: parent
    z: 200
    visible: true
    enabled: opened

    // The dimming layer fades independently from the panel's slide motion.
    Rectangle {
        id: scrim

        anchors.fill: parent
        color: "#99070B11"
        opacity: root.opened ? 1 : 0

        Behavior on opacity {
            NumberAnimation {
                duration: 180
                easing.type: Easing.OutCubic
            }
        }

        MouseArea {
            anchors.fill: parent
            enabled: root.opened
            onClicked: root.dismissed()
        }
    }

    Rectangle {
        id: panel

        width: Math.round(root.width * 0.5)
        anchors.top: parent.top
        anchors.bottom: parent.bottom
        radius: 18
        clip: true
        color: "#B91B2630"

        // Move completely off-screen when closed, then slide into place.
        x: root.opened ? 0 : -width

        Behavior on x {
            NumberAnimation {
                duration: 320
                easing.type: Easing.OutCubic
            }
        }

        // Capture the wallpaper beneath the panel and blur it for the
        // Windows 11 Widgets-style acrylic surface.
        ShaderEffectSource {
            id: backdrop
            anchors.fill: parent
            sourceItem: root.backgroundSource
            sourceRect: Qt.rect(0, 0, panel.width, panel.height)
            live: true
            hideSource: false
            recursive: false
            visible: root.backgroundSource !== null
        }

        MultiEffect {
            anchors.fill: parent
            source: backdrop
            blurEnabled: true
            blur: 1.0
            blurMax: 48
            visible: root.backgroundSource !== null
        }

        // Empty acrylic surface for now; content will be added later.
        Rectangle {
            anchors.fill: parent
            color: "#C91B2732"
            gradient: Gradient {
                GradientStop { position: 0.0; color: "#D9273944" }
                GradientStop { position: 0.52; color: "#C91B2732" }
                GradientStop { position: 1.0; color: "#D5101821" }
            }
        }

        Rectangle {
            anchors.fill: parent
            color: "transparent"
            border.width: 1
            border.color: "#38E8F4F0"
        }
    }
}
