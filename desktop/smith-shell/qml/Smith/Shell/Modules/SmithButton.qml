import QtQuick

Item {
    id: root

    signal clicked()

    implicitWidth: 44
    implicitHeight: 44

    Rectangle {
        anchors.fill: parent
        radius: 15
        color: mouseArea.containsMouse ? "#D92A3A45" : "#A91B2932"
        border.width: 1
        border.color: mouseArea.containsMouse ? "#8B9DE5D1" : "#4C9DE5D1"

        Rectangle {
            anchors.fill: parent
            anchors.margins: 5
            radius: 11
            color: "#243E7468"
            border.width: 1
            border.color: "#326CB9A8"
        }

        Text {
            anchors.centerIn: parent
            text: "S"
            color: "#C4F5E8"
            font.pixelSize: 21
            font.weight: Font.DemiBold
        }

        Rectangle {
            width: 6
            height: 6
            radius: 3
            color: "#79D6B5"
            border.width: 1
            border.color: "#17252B"
            anchors.right: parent.right
            anchors.bottom: parent.bottom
            anchors.rightMargin: 5
            anchors.bottomMargin: 5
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
