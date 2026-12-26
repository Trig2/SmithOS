import QtQuick

Item {
    id: root

    // Supported modes: "autoHide" and "alwaysVisible".
    // Keep this property user-configurable through desktop settings later.
    property string visibilityMode: "autoHide"
    property bool barVisible: visibilityMode === "alwaysVisible"

    signal smithClicked()

    implicitHeight: 56
    anchors.left: parent.left
    anchors.right: parent.right
    anchors.bottom: parent.bottom
    z: 100

    function reveal() {
        hideTimer.stop()
        barVisible = true
    }

    function scheduleHide() {
        if (visibilityMode === "autoHide")
            hideTimer.restart()
    }

    onVisibilityModeChanged: {
        if (visibilityMode === "alwaysVisible") {
            hideTimer.stop()
            barVisible = true
        } else {
            scheduleHide()
        }
    }

    Timer {
        id: hideTimer
        interval: 1400
        repeat: false
        onTriggered: {
            if (visibilityMode === "autoHide" && !barHover.hovered)
                root.barVisible = false
        }
    }

    Item {
        id: barContent

        width: parent.width
        height: 48
        y: root.barVisible ? 2 : root.height - 3

        Behavior on y {
            NumberAnimation {
                duration: 220
                easing.type: Easing.OutCubic
            }
        }

        HoverHandler {
            id: barHover
            onHoveredChanged: {
                if (hovered)
                    root.reveal()
                else
                    root.scheduleHide()
            }
        }

        SmithButton {
            anchors.left: parent.left
            anchors.leftMargin: 16
            anchors.verticalCenter: parent.verticalCenter
            onClicked: root.smithClicked()
        }

        Dock {
            anchors.horizontalCenter: parent.horizontalCenter
            anchors.verticalCenter: parent.verticalCenter
        }

        NotificationButton {
            anchors.right: parent.right
            anchors.rightMargin: 16
            anchors.verticalCenter: parent.verticalCenter
        }
    }

    // A narrow, persistent activation zone remains at the screen edge.
    MouseArea {
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.bottom: parent.bottom
        height: 3
        z: 2
        hoverEnabled: true
        acceptedButtons: Qt.NoButton
        onEntered: root.reveal()
    }

    Component.onCompleted: {
        if (visibilityMode === "autoHide")
            barVisible = false
    }
}
