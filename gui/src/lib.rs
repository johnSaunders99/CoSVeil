//! Typed, headless bridge used by the desktop UI and the real-CLI integration tests.
pub mod args;
mod commands;
#[cfg(any(unix, test))]
#[path = "../../src/direct_exec.rs"]
mod direct_exec;
pub mod files;
pub mod fonts;
pub mod models;
#[path = "../../src/native_tool.rs"]
mod native_tool;
#[path = "../../src/os_path.rs"]
mod os_path;
pub mod runner;
#[cfg(unix)]
mod unix_flags;
#[cfg(windows)]
#[path = "../../src/win_file_info/handle.rs"]
mod win_handle;
