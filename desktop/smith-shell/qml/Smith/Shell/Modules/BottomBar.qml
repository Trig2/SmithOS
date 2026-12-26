import QtQuick

Item {
    id: root

    implicitHeight: 104
    anchors.left: parent.left
    anchors.right: parent.right
    anchors.bottom: parent.bottom

    Rectangle {
        anchors.fill: parent
        color: "#B90B1119"

        Rectangle {
            anchors.top: parent.top
            anchors.left: parent.left
            anchors.right: parent.right
            height: 1
            color: "#28E1F4EE"
        }
    }

    SmithWidget {
        id: smithWidget
        anchors.left: parent.left
        anchors.leftMargin: 28
        anchors.verticalCenter: parent.verticalCenter
    }

    Dock {
        id: appDock
        anchors.horizontalCenter: parent.horizontalCenter
        anchors.verticalCenter: parent.verticalCenter
    }

    NotificationButton {
        id: notificationButton
        anchors.right: parent.right
        anchors.rightMargin: 28
        anchors.verticalCenter: parent.verticalCenter
    }
}
