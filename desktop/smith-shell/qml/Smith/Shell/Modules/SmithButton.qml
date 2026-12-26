import QtQuick

Item {
    id: root

    signal clicked()

    implicitWidth: 36
    implicitHeight: 36

    Rectangle {
        anchors.fill: parent
        radius: 12
        color: mouseArea.containsMouse ? "#D52C3B45" : "#A91B2932"
        border.width: 1
        border.color: mouseArea.containsMouse ? "#709DE5D1" : "#359DE5D1"

        Text {
            anchors.centerIn: parent
            text: "S"
            color: "#C4F5E8"
            font.pixelSize: 18
            font.weight: Font.DemiBold
        }

        Rectangle {
            width: 5
            height: 5
            radius: 3
            color: "#79D6B5"
            anchors.right: parent.right
            anchors.bottom: parent.bottom
            anchors.rightMargin: 4
            anchors.bottomMargin: 4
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
