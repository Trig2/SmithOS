import Quickshell
import "qml/Smith/Shell/Modules"

ShellRoot {
    Variants {
        model: Quickshell.screens

        Desktop {
            required property var modelData
        }
    }
}
