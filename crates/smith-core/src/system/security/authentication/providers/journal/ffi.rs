//! FFI bindings for libsystemd-journal (sd_journal_* API).
//! Read-only access to the systemd journal for authentication event discovery.
//! Never modifies journal files.
//!
//! Links against libsystemd (provided by libsystemd-dev on Debian/Ubuntu).

use libc::{c_char, c_int, c_void, size_t};
use std::ffi::CString;
use std::ptr;

/// Opaque journal object from libsystemd.
pub type SdJournal = c_void;

/// Journal open flags.
#[allow(dead_code)]
pub const SD_JOURNAL_LOCAL: c_int = 1;
#[allow(dead_code)]
pub const SD_JOURNAL_RUNTIME_ONLY: c_int = 2;
#[allow(dead_code)]
pub const SD_JOURNAL_SYSTEM_ONLY: c_int = 4;
#[allow(dead_code)]
pub const SD_JOURNAL_CURRENT_USER: c_int = 8;

/// Journal data field names relevant to authentication events.
#[allow(dead_code)]
pub const FIELD_SYSLOG_IDENTIFIER: &str = "SYSLOG_IDENTIFIER\0";
#[allow(dead_code)]
pub const FIELD_MESSAGE: &str = "MESSAGE\0";
#[allow(dead_code)]
pub const FIELD_PRIORITY: &str = "PRIORITY\0";
#[allow(dead_code)]
pub const FIELD_PID: &str = "_PID\0";
#[allow(dead_code)]
pub const FIELD_UID: &str = "_UID\0";
#[allow(dead_code)]
pub const FIELD_TIMESTAMP: &str = "_SOURCE_REALTIME_TIMESTAMP\0";
#[allow(dead_code)]
pub const FIELD_COMM: &str = "_COMM\0";
#[allow(dead_code)]
pub const FIELD_EXE: &str = "_EXE\0";

#[link(name = "systemd")]
unsafe extern "C" {
    /// Open the systemd journal.
    pub fn sd_journal_open(ret: *mut *mut SdJournal, flags: c_int) -> c_int;
    /// Move to the next journal entry.
    #[allow(dead_code)]
    pub fn sd_journal_next(j: *mut SdJournal) -> c_int;
    /// Move to the previous journal entry.
    pub fn sd_journal_previous(j: *mut SdJournal) -> c_int;
    /// Get a data field from the current journal entry.
    pub fn sd_journal_get_data(
        j: *mut SdJournal,
        field: *const c_char,
        data: *mut *const c_void,
        length: *mut size_t,
    ) -> c_int;
    /// Check if the journal is reliable (not corrupted).
    pub fn sd_journal_reliable_fd(j: *mut SdJournal) -> c_int;
    /// Seek to the tail (most recent) of the journal.
    pub fn sd_journal_seek_tail(j: *mut SdJournal) -> c_int;
    /// Seek to the head (oldest) of the journal.
    #[allow(dead_code)]
    pub fn sd_journal_seek_head(j: *mut SdJournal) -> c_int;
    /// Close the journal handle.
    pub fn sd_journal_close(j: *mut SdJournal) -> c_int;
}

/// Wrapper around an open sd_journal handle with automatic cleanup.
pub struct JournalHandle {
    ptr: *mut SdJournal,
}

impl JournalHandle {
    /// Open the local systemd journal.
    pub fn open_local() -> Result<Self, c_int> {
        let mut ptr: *mut SdJournal = ptr::null_mut();
        let rc = unsafe { sd_journal_open(&mut ptr, SD_JOURNAL_LOCAL) };
        if rc < 0 {
            return Err(rc);
        }
        Ok(Self { ptr })
    }

    /// Seek to the tail of the journal (most recent entries first when
    /// combined with `sd_journal_previous`).
    pub fn seek_tail(&self) -> c_int {
        unsafe { sd_journal_seek_tail(self.ptr) }
    }

    /// Move to the previous journal entry.
    pub fn previous(&self) -> c_int {
        unsafe { sd_journal_previous(self.ptr) }
    }

    /// Move to the next journal entry.
    #[allow(dead_code)]
    pub fn next(&self) -> c_int {
        unsafe { sd_journal_next(self.ptr) }
    }

    /// Get a data field from the current entry.
    pub fn get_data(&self, field: &str) -> Result<Option<String>, c_int> {
        let c_field = match CString::new(field) {
            Ok(s) => s,
            Err(_) => return Err(libc::EINVAL),
        };
        let mut data: *const c_void = ptr::null();
        let mut length: size_t = 0;
        let rc = unsafe { sd_journal_get_data(self.ptr, c_field.as_ptr(), &mut data, &mut length) };
        if rc < 0 {
            // -ENOENT means the field doesn't exist in this entry.
            if rc == -libc::ENOENT {
                return Ok(None);
            }
            return Err(rc);
        }
        if data.is_null() || length == 0 {
            return Ok(None);
        }
        // The data may not be null-terminated; copy length bytes.
        let slice = unsafe { std::slice::from_raw_parts(data as *const u8, length) };
        // Trim trailing newline/null for cleaner strings.
        let end = slice
            .iter()
            .rposition(|b| *b != 0 && *b != b'\n')
            .map(|i| i + 1)
            .unwrap_or(0);
        let trimmed = &slice[..end];
        String::from_utf8(trimmed.to_vec())
            .ok()
            .map(Some)
            .ok_or(libc::EILSEQ as c_int)
    }

    /// Check if the journal is reliable.
    pub fn is_reliable(&self) -> c_int {
        unsafe { sd_journal_reliable_fd(self.ptr) }
    }
}

impl Drop for JournalHandle {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe { sd_journal_close(self.ptr) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn journal_constants_defined() {
        assert_eq!(SD_JOURNAL_LOCAL, 1);
        assert_eq!(SD_JOURNAL_RUNTIME_ONLY, 2);
        assert_eq!(SD_JOURNAL_SYSTEM_ONLY, 4);
        assert_eq!(SD_JOURNAL_CURRENT_USER, 8);
    }

    #[test]
    fn field_names_end_with_null() {
        assert!(FIELD_SYSLOG_IDENTIFIER.ends_with('\0'));
        assert!(FIELD_MESSAGE.ends_with('\0'));
        assert!(FIELD_PRIORITY.ends_with('\0'));
    }
}
