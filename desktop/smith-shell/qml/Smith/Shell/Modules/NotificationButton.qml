import QtQuick

Item {
    id: root

    property int unreadCount: 0
    signal clicked()

    implicitWidth: 36
    implicitHeight: 36

    Rectangle {
        anchors.fill: parent
        radius: 12
        color: mouseArea.containsMouse ? "#D52C3B45" : "#A91B2932"
        border.width: 1
        border.color: mouseArea.containsMouse ? "#709DE5D1" : "#359DE5D1"

        Canvas {
            width: 17
            height: 19
            anchors.centerIn: parent

            onPaint: {
                const ctx = getContext("2d")
                ctx.reset()
                ctx.strokeStyle = "#DCE9E8"
                ctx.lineWidth = 1.7
                ctx.lineCap = "round"
                ctx.lineJoin = "round"

                ctx.beginPath()
                ctx.moveTo(9, 2)
                ctx.bezierCurveTo(5.5, 2, 4, 5, 4, 9)
                ctx.lineTo(4, 14)
                ctx.quadraticCurveTo(4, 16, 2, 17)
                ctx.lineTo(16, 17)
                ctx.quadraticCurveTo(14, 16, 14, 14)
                ctx.lineTo(14, 9)
                ctx.bezierCurveTo(14, 5, 12.5, 2, 9, 2)
                ctx.stroke()

                ctx.beginPath()
                ctx.moveTo(7.5, 20)
                ctx.quadraticCurveTo(9, 22, 10.5, 20)
                ctx.stroke()
            }
        }

        Rectangle {
            visible: root.unreadCount > 0
            width: 7
            height: 7
            radius: 4
            color: "#F07878"
            border.width: 1
            border.color: "#18212A"
            anchors.right: parent.right
            anchors.top: parent.top
            anchors.rightMargin: 5
            anchors.topMargin: 5
        }
    }

    MouseArea {
        id: mouseArea
        anchors.fill: parent
        hoverEnabled: true
        cursorShape: Qt.PointingHandCursor
        onClicked: root.clicked()
    }
}
