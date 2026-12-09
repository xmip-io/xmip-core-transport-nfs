//! The file handles a session gives: a number each, never the name, so a
//! name of any length — a sent file's beside its target is long — has one
//! within the sixty-four bytes RFC 1813 allows a handle, and a handle
//! follows its file through a rename. Until 2026-12-05 a handle was its
//! file's name, and a name over sixty-four bytes had none a client took.

use std::collections::BTreeMap;

use crate::procedure::Handle;

/// The root of the export: one byte, which no file's handle is.
pub(super) const ROOT: &[u8] = &[0];

/// The handles given so far, and the name each is now.
#[derive(Debug, Default)]
pub(super) struct Handles {
    /// The name each handle's number is now.
    names: BTreeMap<u64, String>,
    /// The number each name was given.
    numbers: BTreeMap<String, u64>,
    /// The number the last handle was given.
    last: u64,
}

impl Handles {
    /// The handle of `name`: the one it was given, or a new one.
    pub(super) fn of(&mut self, name: &str) -> Handle {
        let number = if let Some(number) = self.numbers.get(name) {
            *number
        } else {
            // One session never gives 2^64 handles.
            self.last = self.last.wrapping_add(1);
            self.numbers.insert(name.to_string(), self.last);
            self.names.insert(self.last, name.to_string());
            self.last
        };
        Handle(number.to_be_bytes().to_vec())
    }

    /// The name `handle` is now, the root's empty; `None` for one this
    /// session never gave or whose file is gone, a stale handle.
    pub(super) fn name(&self, handle: &Handle) -> Option<String> {
        if handle.0 == ROOT {
            return Some(String::new());
        }
        let number = u64::from_be_bytes(*handle.0.as_slice().as_array()?);
        self.names.get(&number).cloned()
    }

    /// `from`'s handle names `to` now, and the one `to` had is stale.
    pub(super) fn renamed(&mut self, from: &str, to: &str) {
        if from == to {
            return;
        }
        self.forget(to);
        if let Some(number) = self.numbers.remove(from) {
            self.numbers.insert(to.to_string(), number);
            self.names.insert(number, to.to_string());
        }
    }

    /// `name`'s handle is stale: its file is gone.
    pub(super) fn forget(&mut self, name: &str) {
        if let Some(number) = self.numbers.remove(name) {
            self.names.remove(&number);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A handle is a number whatever its name's length, follows its file
    /// through a rename, and is stale once its file is gone.
    #[test]
    fn a_handle_is_short_follows_a_rename_and_goes_stale() {
        let mut handles = Handles::default();
        let long = format!("1.edi.xmip-sending.{}~{:032x}.0.1", "x".repeat(80), 7);
        let written = handles.of(&long);
        assert!(written.0.len() <= 64);
        assert_eq!(handles.of(&long), written, "the one it was given");
        let target = handles.of("1.edi");
        handles.renamed(&long, "1.edi");
        assert_eq!(handles.name(&written).as_deref(), Some("1.edi"));
        assert_eq!(handles.name(&target), None, "the replaced file's");
        assert_eq!(handles.of("1.edi"), written);
        handles.forget("1.edi");
        assert_eq!(handles.name(&written), None);
        assert_eq!(handles.name(&Handle(ROOT.to_vec())).as_deref(), Some(""));
    }
}
