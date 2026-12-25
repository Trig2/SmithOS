//! Mouse and keyboard control.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MouseButton {
    Left,
    Right,
    Middle,
}

#[derive(Debug, Clone)]
pub struct MousePosition {
    pub x: i32,
    pub y: i32,
}

pub trait MouseController: Send + Sync {
    fn move_to(&self, x: i32, y: i32);
    fn click(&self, button: MouseButton);
    fn double_click(&self, button: MouseButton);
    fn scroll(&self, delta_x: i32, delta_y: i32);
    fn position(&self) -> MousePosition;
}

pub trait KeyboardController: Send + Sync {
    fn type_text(&self, text: &str);
    fn press_key(&self, key: &str);
    fn release_key(&self, key: &str);
    fn hotkey(&self, keys: &[&str]);
}
