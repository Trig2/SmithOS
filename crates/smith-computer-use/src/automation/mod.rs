//! Computer-use agent for automated interaction.

use crate::screen::ScreenCapture;

#[derive(Debug, Clone)]
pub struct ComputerUseAction {
    pub action_type: ActionType,
    pub target: Option<String>,
    pub value: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionType {
    Click,
    Type,
    Scroll,
    Move,
    Screenshot,
    Wait,
}

pub trait ComputerUseAgent: Send + Sync {
    fn execute(&self, action: ComputerUseAction) -> Result<(), String>;
    fn screenshot(&self) -> Result<ScreenCapture, String>;
    fn current_state(&self) -> String;
}
