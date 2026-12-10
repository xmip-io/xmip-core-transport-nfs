//! `READDIR` (RFC 1813, section 3.3.16): the names in a directory, asked
//! from the start and answered whole.

use transport::error::{Result, protocol_error};

use codec::cursor::Cursor;
use codec::writer::ByteWriter;

use super::{Handle, put_no_attributes, skip_attributes};
use crate::status::{OK, expect_ok};
use crate::xdr::{Xdr, XdrWrite};

/// `READDIR` arguments from the start, `count` bytes at most.
#[must_use]
pub fn readdir_args(dir: &Handle, count: u32) -> Vec<u8> {
    let mut out = dir.leading(20);
    out.u64_be(0);
    out.fixed(&[0; 8]);
    out.u32_be(count);
    out
}

/// The directory a `READDIR` lists.
///
/// # Errors
/// Where the arguments are cut short.
pub fn take_readdir_args(arguments: &[u8]) -> Result<Handle> {
    Handle::take(&mut Cursor::new(arguments))
}

/// A successful `READDIR` result listing every name, the whole directory.
#[must_use]
pub fn readdir_ok<'n>(names: impl IntoIterator<Item = &'n str>) -> Vec<u8> {
    let mut out = Vec::new();
    out.u32_be(OK);
    put_no_attributes(&mut out);
    out.fixed(&[0; 8]);
    // Each entry's file id, then its cookie: the first entry's are 2 and 1.
    for ((fileid, cookie), name) in (2u64..).zip(1u64..).zip(names) {
        out.bool(true);
        out.u64_be(fileid);
        out.string(name);
        out.u64_be(cookie);
    }
    out.bool(false);
    out.bool(true);
    out
}

/// The names a `READDIR` result carries, `.` and `..` left out.
///
/// # Errors
/// Where the listing failed, or did not reach the end of the directory.
pub fn take_readdir(results: &[u8]) -> Result<Vec<String>> {
    let mut reader = Cursor::new(results);
    expect_ok(&mut reader, "listing")?;
    skip_attributes(&mut reader)?;
    reader.fixed(8)?;
    let mut names = Vec::new();
    while reader.bool()? {
        reader.u64_be()?;
        let name = reader.string()?;
        reader.u64_be()?;
        if name != "." && name != ".." {
            names.push(name);
        }
    }
    if !reader.bool()? {
        return Err(protocol_error("a directory longer than one listing"));
    }
    Ok(names)
}
