import QtQuick

Item {
    id: root

    property bool opened: false

    anchors.fill: parent
    z: 200
    visible: true
    opacity: opened ? 1 : 0
    enabled: opened

    Behavior on opacity {
        NumberAnimation {
            duration: 180
            easing.type: Easing.OutCubic
        }
    }

    // Dim the desktop and bottom bar while the SMITH surface is open.
    Rectangle {
        anchors.fill: parent
        color: "#99070B11"

        MouseArea {
            anchors.fill: parent
            onClicked: root.opened = false
        }
    }

    Rectangle {
        id: panel

        width: Math.round(parent.width * 0.5)
        height: Math.round(parent.height * 0.72)
        anchors.left: parent.left
        anchors.leftMargin: 20
        anchors.bottom: parent.bottom
        anchors.bottomMargin: 20
        radius: 26
        clip: true
        z: 1
        scale: root.opened ? 1 : 0.975
        y: root.opened ? 0 : 18

        gradient: Gradient {
            GradientStop { position: 0.0; color: "#E824303D" }
            GradientStop { position: 0.55; color: "#E617222E" }
            GradientStop { position: 1.0; color: "#ED101820" }
        }

        border.width: 1
        border.color: "#55D8F0E8"

        Behavior on scale {
            NumberAnimation {
                duration: 220
                easing.type: Easing.OutCubic
            }
        }

        Behavior on y {
            NumberAnimation {
                duration: 220
                easing.type: Easing.OutCubic
            }
        }

        Rectangle {
            anchors.fill: parent
            radius: parent.radius
            color: "transparent"
            border.width: 1
            border.color: "#16FFFFFF"
        }

        Column {
            anchors.fill: parent
            anchors.margins: 28
            spacing: 22

            Row {
                width: parent.width
                spacing: 14

                Rectangle {
                    width: 46
                    height: 46
                    radius: 16
                    color: "#263E655C"
                    border.width: 1
                    border.color: "#557BD6B7"

                    Text {
                        anchors.centerIn: parent
                        text: "S"
                        color: "#C9F5E8"
                        font.pixelSize: 23
                        font.weight: Font.DemiBold
                    }
                }

                Column {
                    anchors.verticalCenter: parent.verticalCenter
                    spacing: 3

                    Text {
                        text: "SMITH"
                        color: "#F0F5F4"
                        font.pixelSize: 18
                        font.weight: Font.DemiBold
                        font.letterSpacing: 2
                    }

                    Text {
                        text: "Your system companion"
                        color: "#91A6A8"
                        font.pixelSize: 12
                    }
                }

                Rectangle {
                    width: 9
                    height: 9
                    radius: 5
                    color: "#79D6B5"
                    anchors.verticalCenter: parent.verticalCenter
                }

                Text {
                    text: "READY"
                    color: "#9BDCC5"
                    font.pixelSize: 10
                    font.weight: Font.DemiBold
                    font.letterSpacing: 1
                    anchors.verticalCenter: parent.verticalCenter
                }
            }

            Rectangle {
                width: parent.width
                height: 1
                color: "#24FFFFFF"
            }

            Column {
                width: parent.width
                spacing: 8

                Text {
                    text: "Good to have you here."
                    color: "#F0F5F4"
                    font.pixelSize: 25
                    font.weight: Font.Medium
                }

                Text {
                    width: parent.width
                    text: "Ask SMITH to help with your system, find something, or get work done."
                    color: "#A8B8BA"
                    font.pixelSize: 13
                    wrapMode: Text.WordWrap
                    lineHeight: 1.35
                }
            }
        }

        // Keep clicks inside the panel from reaching the dismissing backdrop.
        MouseArea {
            anchors.fill: parent
            acceptedButtons: Qt.AllButtons
            onClicked: {}
        }
    }
}
