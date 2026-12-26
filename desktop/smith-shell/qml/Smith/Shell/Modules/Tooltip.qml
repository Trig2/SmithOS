import QtQuick

Item {
    id: root

    // Public API
    property string text: ""
    property string position: "top" // top, bottom, left, right
    property real tooltipWidth: 0 // 0 = size to content
    property real tooltipHeight: 34
    property real offset: 10
    property real radius: 9
    property real fontSize: 12
    property bool hovered: false
    property color backgroundColor: "#E91B222B"
    property color textColor: "#F4F6F8"

    anchors.fill: parent
    z: 1000
    opacity: hovered ? 1 : 0
    visible: opacity > 0

    Behavior on opacity {
        NumberAnimation {
            duration: 130
            easing.type: Easing.OutCubic
        }
    }

    Rectangle {
        id: bubble

        width: root.tooltipWidth > 0
            ? root.tooltipWidth
            : Math.max(54, label.implicitWidth + 24)
        height: root.tooltipHeight
        radius: root.radius
        color: root.backgroundColor
        border.width: 1
        border.color: "#24FFFFFF"

        x: {
            if (root.position === "left")
                return -width - root.offset
            if (root.position === "right")
                return parent.width + root.offset
            return (parent.width - width) / 2
        }

        y: {
            if (root.position === "bottom")
                return parent.height + root.offset
            if (root.position === "left" || root.position === "right")
                return (parent.height - height) / 2
            return -height - root.offset
        }

        scale: root.hovered ? 1 : 0.96
        transformOrigin: Item.Center

        Behavior on scale {
            NumberAnimation {
                duration: 130
                easing.type: Easing.OutCubic
            }
        }

        Text {
            id: label

            anchors.centerIn: parent
            text: root.text
            color: root.textColor
            font.pixelSize: root.fontSize
            font.weight: Font.Medium
            horizontalAlignment: Text.AlignHCenter
            verticalAlignment: Text.AlignVCenter
        }
    }
}
