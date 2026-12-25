//! Hardware discovery modules.
//! Read-only discovery of CPU, memory, storage, devices, DMI, battery, and
//! temperature sensors.

pub mod battery;
pub mod cpu;
pub mod devices;
pub mod dmi;
pub mod kernel_security;
pub mod memory;
pub mod security_hardware;
pub mod storage;
pub mod temperature;
