//! SMITH Computer-Use — screen capture, mouse/keyboard control, and automation.
//!
//! Provides controlled computer-use capabilities for the SMITH agent:
//! - Screen capture and analysis
//! - Mouse movement and clicking
//! - Keyboard input
//! - Window management
//!
//! All actions pass through the permission broker.

pub mod automation;
pub mod input;
pub mod screen;

pub use automation::ComputerUseAgent;
pub use input::{KeyboardController, MouseController};
pub use screen::ScreenCapture;
