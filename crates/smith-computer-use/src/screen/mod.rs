//! Screen capture and analysis.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScreenRegion {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScreenCapture {
    pub width: u32,
    pub height: u32,
    pub data: Vec<u8>,
    pub format: ImageFormat,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ImageFormat {
    Png,
    Jpeg,
    Raw,
}

pub trait ScreenProvider: Send + Sync {
    fn capture_full(&self) -> Result<ScreenCapture, String>;
    fn capture_region(&self, region: ScreenRegion) -> Result<ScreenCapture, String>;
    fn screen_size(&self) -> (u32, u32);
}
