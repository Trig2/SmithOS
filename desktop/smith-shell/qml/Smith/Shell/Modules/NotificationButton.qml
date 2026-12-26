import QtQuick

Item {
    id: root

    property int unreadCount: 0
    signal clicked()

    implicitWidth: 54
    implicitHeight: 54

    Rectangle {
        anchors.fill: parent
        radius: 18
        color: mouseArea.containsMouse ? "#E025303B" : "#B81A242E"
        border.width: 1
        border.color: mouseArea.containsMouse ? "#557DD8C8" : "#25D9F5E8"

        Canvas {
            width: 22
            height: 24
            anchors.centerIn: parent

            onPaint: {
                const ctx = getContext("2d")
                ctx.reset()
                ctx.strokeStyle = "#DCE9E8"
                ctx.lineWidth = 1.8
                ctx.lineCap = "round"
                ctx.lineJoin = "round"

                ctx.beginPath()
                ctx.moveTo(11, 2)
                ctx.bezierCurveTo(7, 2, 5, 5, 5, 10)
                ctx.lineTo(5, 15)
                ctx.quadraticCurveTo(5, 17, 2, 19)
                ctx.lineTo(20, 19)
                ctx.quadraticCurveTo(17, 17, 17, 15)
                ctx.lineTo(17, 10)
                ctx.bezierCurveTo(17, 5, 15, 2, 11, 2)
                ctx.stroke()

                ctx.beginPath()
                ctx.moveTo(9, 22)
                ctx.quadraticCurveTo(11, 24, 13, 22)
                ctx.stroke()
            }
        }

        Rectangle {
            visible: root.unreadCount > 0
            width: 8
            height: 8
            radius: 4
            color: "#F07878"
            border.width: 1
            border.color: "#18212A"
            anchors.right: parent.right
            anchors.top: parent.top
            anchors.rightMargin: 10
            anchors.topMargin: 9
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
