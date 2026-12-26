# SmithOS Desktop Shell

The SmithOS desktop shell is a standalone Quickshell application. It is intentionally kept outside the Rust Cargo workspace.

## Current status

The shell provides a per-monitor fullscreen wallpaper preview and a first bottom-bar UI pass.

- The wallpaper is implemented as a reusable `DesktopSurface`.
- The bottom bar spans the full screen width.
- The SMITH widget occupies the left zone and exposes telemetry presentation properties.
- The application dock is centered independently of the side zones.
- The notification control occupies the right zone and exposes an unread-count property and click signal.

The current GNOME-compatible preview uses a regular fullscreen Qt Quick window. It is an ordinary application window, not a true desktop background. A compositor-specific layer-shell host can be added separately for Hyprland while reusing the same visual components.

### Telemetry status

The SMITH widget currently displays explicit unavailable placeholders for CPU, memory, and network values. It does not fabricate readings. The next integration step is to connect it to a QML-facing service adapter backed by SMITH's system-awareness services. The QML layer must remain read-only for system telemetry; privileged operations belong in the Rust permission and execution architecture.

The dock icons are visual placeholders at this stage. Application discovery, pinning, launching, and running-state indicators are not implemented yet. The notification control is also presentation-only until connected to the notification service.

## Requirements

- A graphical session (Wayland is the current development target).
- Quickshell installed and available as `quickshell`.
- Qt/QML runtime dependencies required by the installed Quickshell package.

Hyprland remains the intended compositor direction for the native SMITH OS desktop. The current fullscreen preview also supports UI development from GNOME without logging out or changing the active compositor.

## Run

From the repository root:

```bash
quickshell --path desktop/smith-shell
```

Or run the entry file directly:

```bash
quickshell --path desktop/smith-shell/shell.qml
```

## Source layout

```text
desktop/smith-shell/
├── shell.qml
├── README.md
└── qml/
    └── Smith/
        └── Shell/
            ├── Modules/
            │   ├── BottomBar.qml
            │   ├── Desktop.qml
            │   ├── DesktopSurface.qml
            │   ├── Dock.qml
            │   ├── Launcher.qml
            │   ├── LockScreen.qml
            │   ├── NotificationButton.qml
            │   ├── NotificationCenter.qml
            │   ├── QuickSettings.qml
            │   ├── SmithWidget.qml
            │   ├── TopBar.qml
            │   └── Workspaces.qml
            └── Services/
                └── README.md
```

## Architecture constraints

1. Keep the shell independent from the Rust Cargo workspace.
2. Keep compositor-specific window integration separate from reusable UI surfaces.
3. Keep privileged operations out of QML; route them through authorized Rust services.
4. Keep UI state and system state separate.
5. Keep telemetry read-only in the shell and source it from trusted system-awareness services.
6. Keep visual styling and design tokens aligned with the approved Figma design system as it evolves.
7. Add modules when they are implemented; avoid creating empty placeholder directories merely to match a future folder tree.
