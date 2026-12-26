# SmithOS Desktop Shell

The SmithOS desktop shell is a standalone Quickshell application. It is intentionally kept outside the Rust Cargo workspace.

## Current status

The shell currently provides a per-monitor desktop background surface. It loads the bundled nature wallpaper from `assets/wallpapers/nature/nature.jpg` and scales it with aspect-ratio preservation.

The desktop surface is deliberately limited to the wallpaper foundation. Panels, dock, launcher, notifications, settings, interactions, and the visual design system will be developed separately.

## Requirements

- A Wayland session.
- Quickshell installed and available as `quickshell`.
- Qt/QML runtime dependencies required by the installed Quickshell package.

Hyprland is the current compositor direction under consideration. The shell keeps compositor-specific behavior isolated so that it can be adapted to other supported Wayland compositors.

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
2. Keep compositor-specific APIs isolated in the shell layer.
3. Keep privileged operations out of QML; route them through authorized Rust services.
4. Keep UI state and system state separate.
5. Keep visual styling and design tokens deferred until the Figma design system is approved.
6. Add modules when they are implemented; avoid creating empty placeholder directories merely to match a future folder tree.
