import QtQuick

Item {
    id: root

    property string statusText: "Waiting for system telemetry"
    property string cpuText: "—"
    property string memoryText: "—"
    property string networkText: "—"

    implicitWidth: 360
    implicitHeight: 68

    Rectangle {
        anchors.fill: parent
        radius: 20
        color: "#C916202B"
        border.width: 1
        border.color: "#24D9F5E8"
    }

    Row {
        anchors.fill: parent
        anchors.leftMargin: 13
        anchors.rightMargin: 13
        spacing: 12

        Rectangle {
            width: 42
            height: 42
            anchors.verticalCenter: parent.verticalCenter
            radius: 14
            color: "#243D625C"
            border.width: 1
            border.color: "#477DD8C8"

            Text {
                anchors.centerIn: parent
                text: "S"
                color: "#A8F0DF"
                font.pixelSize: 21
                font.weight: Font.DemiBold
            }
        }

        Column {
            anchors.verticalCenter: parent.verticalCenter
            spacing: 5
            width: parent.width - 67

            Row {
                spacing: 7

                Text {
                    text: "SMITH"
                    color: "#F2F5F7"
                    font.pixelSize: 12
                    font.weight: Font.Bold
                    font.letterSpacing: 1.5
                }

                Rectangle {
                    width: 6
                    height: 6
                    radius: 3
                    anchors.verticalCenter: parent.verticalCenter
                    color: "#E6B86A"
                }

                Text {
                    text: "SYSTEM INTELLIGENCE"
                    color: "#8EAAA7"
                    font.pixelSize: 9
                    font.weight: Font.Medium
                    font.letterSpacing: 0.8
                }
            }

            Text {
                width: parent.width
                text: root.statusText
                color: "#AAB7C1"
                font.pixelSize: 10
                elide: Text.ElideRight
            }

            Row {
                spacing: 13

                Repeater {
                    model: [
                        { label: "CPU", value: root.cpuText },
                        { label: "RAM", value: root.memoryText },
                        { label: "NET", value: root.networkText }
                    ]

                    delegate: Row {
                        required property var modelData
                        spacing: 4

                        Text {
                            text: modelData.label
                            color: "#70858E"
                            font.pixelSize: 9
                            font.weight: Font.DemiBold
                        }

                        Text {
                            text: modelData.value
                            color: "#D5E2E3"
                            font.pixelSize: 9
                            font.weight: Font.Medium
                        }
                    }
                }
            }
        }
    }
}
