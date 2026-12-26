# SmithOS Desktop Shell

The SmithOS desktop shell is a standalone Quickshell application. It is intentionally kept outside the Rust Cargo workspace.

## Current status

The shell currently provides a per-monitor fullscreen wallpaper preview. It loads the bundled nature wallpaper from `assets/wallpapers/nature/nature.jpg` and scales it with aspect-ratio preservation.

The wallpaper is implemented as a reusable `DesktopSurface`. The current `Desktop` window uses a regular Qt Quick fullscreen window so the UI can be previewed inside GNOME/Mutter without requiring the wlr-layer-shell protocol.

This GNOME-compatible preview is an ordinary fullscreen application window, not a true desktop background. The compositor may manage it like any other application window. A compositor-specific layer-shell host can be added separately for Hyprland while reusing the same wallpaper surface.

The desktop surface is deliberately limited to the wallpaper foundation. Panels, dock, launcher, notifications, settings, interactions, and the visual design system will be developed separately.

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
            │   ├── Desktop.qml
            │   ├── DesktopSurface.qml
            │   ├── Dock.qml
            │   ├── Launcher.qml
            │   ├── LockScreen.qml
            │   ├── NotificationCenter.qml
            │   ├── QuickSettings.qml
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
5. Keep visual styling and design tokens deferred until the Figma design system is approved.
6. Add modules when they are implemented; avoid creating empty placeholder directories merely to match a future folder tree.
