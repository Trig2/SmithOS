// SMITH Settings Application
import QtQuick 2.15
import QtQuick.Window 2.15
import QtQuick.Layouts 1.15

Window {
    visible: true
    width: 800
    height: 600
    title: "Settings"
    color: "#0f0f1a"
    
    RowLayout {
        anchors.fill: parent
        spacing: 0
        
        // Sidebar
        Rectangle {
            Layout.preferredWidth: 200
            Layout.fillHeight: true
            color: "#16213e"
            
            ColumnLayout {
                anchors.fill: parent
                anchors.margins: 8
                spacing: 4
                
                Repeater {
                    model: ["Appearance", "Network", "Security", "Privacy", "About"]
                    
                    Rectangle {
                        Layout.fillWidth: true
                        height: 36
                        radius: 6
                        color: index === 0 ? "#00d4ff" : "transparent"
                        
                        Text {
                            anchors.left: parent.left
                            anchors.leftMargin: 12
                            anchors.verticalCenter: parent.verticalCenter
                            text: modelData
                            color: index === 0 ? "#0f0f1a" : "#e4e4e4"
                            font.pixelSize: 13
                        }
                    }
                }
            }
        }
        
        // Content
        Rectangle {
            Layout.fillWidth: true
            Layout.fillHeight: true
            color: "#0f0f1a"
            
            Text {
                anchors.centerIn: parent
                text: "Settings"
                color: "#e4e4e4"
                font.pixelSize: 24
            }
        }
    }
}
