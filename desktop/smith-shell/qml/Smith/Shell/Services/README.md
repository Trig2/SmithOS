# Shell service adapters

This directory is reserved for QML-facing service adapters.

Adapters should expose typed, UI-friendly state and request signals. They must not perform privileged system operations directly. System changes and privileged actions belong in Rust services and must pass through the SMITH permission and execution architecture.

Compositor-specific integrations should be isolated so the shell can evolve without coupling every module to one compositor.
