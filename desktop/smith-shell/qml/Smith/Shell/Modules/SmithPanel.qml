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
    opacity: opened ? 1 : 0
    enabled: opened

    Behavior on opacity {
        NumberAnimation {
            duration: 200
            easing.type: Easing.OutCubic
        }
    }

    // Dim the rest of the desktop while the widgets-style surface is open.
    Rectangle {
        anchors.fill: parent
        color: "#99070B11"

        MouseArea {
            anchors.fill: parent
            onClicked: root.dismissed()
        }
    }

    Rectangle {
        id: panel

        width: Math.round(parent.width * 0.5)
        anchors.left: parent.left
        anchors.top: parent.top
        anchors.bottom: parent.bottom
        radius: 18
        clip: true
        z: 1
        color: "#B91B2630"

        x: root.opened ? 0 : -width * 0.035

        Behavior on x {
            NumberAnimation {
                duration: 260
                easing.type: Easing.OutCubic
            }
        }

        // Capture only the wallpaper beneath this panel and blur it like
        // the acrylic surface used by the Windows 11 widgets board.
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

        // Acrylic tint and subtle lighting sit above the blurred wallpaper.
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

        Column {
            anchors.fill: parent
            anchors.margins: 30
            spacing: 24

            Row {
                width: parent.width
                spacing: 14

                Rectangle {
                    width: 46
                    height: 46
                    radius: 15
                    color: "#3A55736A"
                    border.width: 1
                    border.color: "#667BD6B7"

                    Text {
                        anchors.centerIn: parent
                        text: "S"
                        color: "#D5FFF0"
                        font.pixelSize: 23
                        font.weight: Font.DemiBold
                    }
                }

                Column {
                    anchors.verticalCenter: parent.verticalCenter
                    spacing: 3

                    Text {
                        text: "SMITH"
                        color: "#F4F8F7"
                        font.pixelSize: 18
                        font.weight: Font.DemiBold
                        font.letterSpacing: 2
                    }

                    Text {
                        text: "Your system companion"
                        color: "#B0C0C2"
                        font.pixelSize: 12
                    }
                }

                Item {
                    width: Math.max(0, parent.width - 250)
                    height: 1
                }

                Rectangle {
                    width: 8
                    height: 8
                    radius: 4
                    color: "#79D6B5"
                    anchors.verticalCenter: parent.verticalCenter
                }

                Text {
                    text: "READY"
                    color: "#A9E6D0"
                    font.pixelSize: 10
                    font.weight: Font.DemiBold
                    font.letterSpacing: 1
                    anchors.verticalCenter: parent.verticalCenter
                }
            }

            Rectangle {
                width: parent.width
                height: 1
                color: "#2EFFFFFF"
            }

            Column {
                width: parent.width
                spacing: 8

                Text {
                    text: "Good to have you here."
                    color: "#F4F8F7"
                    font.pixelSize: 25
                    font.weight: Font.Medium
                }

                Text {
                    width: parent.width
                    text: "Ask SMITH to help with your system, find something, or get work done."
                    color: "#B4C1C3"
                    font.pixelSize: 13
                    wrapMode: Text.WordWrap
                    lineHeight: 1.35
                }
            }
        }

        // Consume clicks inside the panel so only the outer scrim dismisses it.
        MouseArea {
            anchors.fill: parent
            acceptedButtons: Qt.AllButtons
            onClicked: {}
        }
    }
}
