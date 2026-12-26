//@ pragma IconTheme Yaru-dark

import Quickshell
import QtQuick
import "qml/Smith/Shell/Modules"

ShellRoot {
    Variants {
        model: Quickshell.screens

        delegate: Component {
            Desktop {}
        }
    }
}
