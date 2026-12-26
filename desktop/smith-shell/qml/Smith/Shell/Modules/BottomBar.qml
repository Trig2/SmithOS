import QtQuick

Item {
    id: root

    implicitHeight: 76
    anchors.left: parent.left
    anchors.right: parent.right
    anchors.bottom: parent.bottom

    SmithButton {
        anchors.left: parent.left
        anchors.leftMargin: 22
        anchors.verticalCenter: parent.verticalCenter
    }

    Dock {
        anchors.horizontalCenter: parent.horizontalCenter
        anchors.verticalCenter: parent.verticalCenter
    }

    NotificationButton {
        anchors.right: parent.right
        anchors.rightMargin: 22
        anchors.verticalCenter: parent.verticalCenter
    }
}
