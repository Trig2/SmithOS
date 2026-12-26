# SmithOS Desktop Shell

The SmithOS desktop shell is a standalone Quickshell application. It is intentionally kept outside the Rust Cargo workspace.

## Current status

This commit establishes the source layout and Quickshell entry point only. It does not implement desktop surfaces, visual styling, interactions, system integrations, or a design system.

## Requirements

- A Wayland session.
- Quickshell installed and available as `quickshell`.
- Qt/QML runtime dependencies required by the installed Quickshell package.

Hyprland is the current compositor direction under consideration. The shell scaffold does not yet depend on Hyprland-specific APIs so that compositor integration can be isolated behind adapters.

## Run

From the repository root:

```bash
quickshell --path desktop/smith-shell
```

Or run the entry file directly:

```bash
quickshell --path desktop/smith-shell/shell.qml
```

The entry point is deliberately empty. A successful launch currently verifies only that Quickshell can load the project.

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

### Responsibilities

- `shell.qml`: Quickshell process entry point and top-level composition.
- `Modules/`: independently developed desktop surfaces.
- `Services/`: QML-facing adapters for system and SMITH services. Rust remains the owner of privileged/system operations.
- `assets/` (to be introduced when needed): exported design assets and fonts.
- `design/` (to be introduced after the Figma design system is approved): design tokens and shared visual rules.

## Architecture constraints

1. Keep the shell independent from the Rust Cargo workspace.
2. Keep compositor-specific APIs behind dedicated adapters.
3. Keep privileged operations out of QML; route them through authorized Rust services.
4. Keep UI state and system state separate.
5. Do not introduce visual tokens or component styling before the Figma design system is approved.
6. Add modules when they are implemented; avoid creating empty placeholder directories merely to match a future folder tree.
