# SmithOS Desktop Shell

The SmithOS desktop shell is a standalone Quickshell application. It is intentionally kept outside the Rust Cargo workspace.

## Current status

The shell provides a per-monitor fullscreen wallpaper preview and a compact floating bottom bar.

- The wallpaper is implemented as a reusable `DesktopSurface`.
- The bottom bar has no full-width background panel; its controls float over the wallpaper.
- The compact SMITH launcher sits on the left, the application dock is centered, and notifications sit on the right.
- The bar auto-hides by default, slides back in when the pointer reaches the bottom screen edge, and remains visible while hovered.
- The bar supports `autoHide` and `alwaysVisible` modes.

The current GNOME-compatible preview uses a regular fullscreen Qt Quick window. It is an ordinary application window, not a true desktop background. A compositor-specific layer-shell host can be added separately for Hyprland while reusing the same visual components.

## Bottom bar preference

The default is `autoHide`. The current preview exposes the preference on the `Desktop` window:

```qml
property string bottomBarVisibilityMode: "autoHide"
```

Set it to `"alwaysVisible"` to keep the bar on screen. The preference is deliberately isolated from the visual component so the future Settings UI can control and persist it without changing the bar implementation.

## Telemetry status

The SMITH control opens a half-width, full-height acrylic panel inspired by the Windows 11 widgets board. It blurs the wallpaper beneath the panel, dims the rest of the desktop, and can be dismissed by clicking outside. Conversational controls and live contextual system information will be connected in a later stage. Live telemetry must come from a QML-facing adapter backed by SMITH's system-awareness services; the QML layer remains read-only.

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
            │   ├── SmithButton.qml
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
