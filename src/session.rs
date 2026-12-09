//! The server's side of one connection: what a test puts at the far end,
//! and what a Receive Location that accepts writes directly runs.
//!
//! Not an NFS server. One session serves one client over one export kept
//! in memory: the mount program and the NFS program on the one port, a
//! root handle and a handle per file (`session/handles.rs`), and the eight
//! procedures a Stream takes. A file is handed up as a Stream when the
//! client commits it — the one call that says the writer is done — and a
//! sent file written beside its target as it is renamed into place, never
//! under the name it was written and committed as (`crate::placing`;
//! ADR-0024, amendment 2026-12-05). A file is served back to reads and
//! listings until it is removed; a `LOOKUP` answers with its length and
//! when it was last written. Who a caller says it is is taken as it comes.

use std::collections::BTreeMap;
use std::io::BufReader;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

use net::MAX_BODY;
use transport::claim::{is_unfinished, may_arrive};
use transport::error::Result;
use transport::socket;
use transport::taken::Taken;

use crate::attributes::{Stamp, Written};
use crate::client::RECORD;
use crate::mount;
use crate::procedure::{self, Handle};
use crate::rpc::{self, Call, Outcome, Reply};
use crate::status;

mod handles;

use handles::{Handles, ROOT};

/// What the client did, as [`Session::next_event`] reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// The client mounted this path.
    Mounted(String),
    /// The client created this name.
    Created(String),
    /// The client wrote this many bytes at this offset of this name.
    Written(String, u64, usize),
    /// A file arrived whole: the client committed one under a name that may
    /// arrive, or renamed a sent file into place; here is the Stream.
    Committed(Taken),
    /// The client read this name.
    Read(String),
    /// The client listed the export.
    Listed,
    /// The client removed this name.
    Removed(String),
    /// The client unmounted.
    Unmounted,
}

/// One client's connection to the export kept in memory.
#[derive(Debug)]
pub struct Session {
    reader: BufReader<TcpStream>,
    writer: TcpStream,
    peer: SocketAddr,
    export: String,
    files: BTreeMap<String, Vec<u8>>,
    /// When each file was last written, which a `LOOKUP` gives.
    written: Written,
    /// The handle each file was given.
    handles: Handles,
}

impl Session {
    /// Accept one client on `listener`, serving `export`.
    ///
    /// # Errors
    /// Where the connection could not be accepted.
    pub fn accept(listener: &TcpListener, export: &str, timeout: Option<Duration>) -> Result<Self> {
        let (stream, peer) = socket::accept_tcp(listener, timeout)?;
        let (reader, writer) = socket::split(stream)?;
        Ok(Self {
            reader,
            writer,
            peer,
            export: export.to_string(),
            files: BTreeMap::new(),
            written: Written::default(),
            handles: Handles::default(),
        })
    }

    /// Serve these files to lookups, reads and listings.
    #[must_use]
    pub fn with_files(mut self, files: BTreeMap<String, Vec<u8>>) -> Self {
        self.files = files;
        self
    }

    /// What the export holds now, commits included.
    #[must_use]
    pub fn files(&self) -> &BTreeMap<String, Vec<u8>> {
        &self.files
    }

    /// The next file the client commits, or `None` when it closed.
    ///
    /// # Errors
    /// Where the connection broke, or nothing arrived before the timeout.
    pub fn next_store(&mut self) -> Result<Option<Taken>> {
        loop {
            match self.next_event()? {
                Some(Event::Committed(arrived)) => return Ok(Some(arrived)),
                Some(_) => {}
                None => return Ok(None),
            }
        }
    }

    /// The next thing the client did with the export, or `None` when it
    /// closed. Lookups are answered on the way.
    ///
    /// # Errors
    /// Where the connection broke, or nothing arrived before the timeout.
    pub fn next_event(&mut self) -> Result<Option<Event>> {
        loop {
            let Some(record) = rpc::read_record(&mut self.reader, RECORD)? else {
                return Ok(None);
            };
            let call = Call::from_bytes(&record)?;
            let (outcome, event) = self.answer(&call);
            let reply = Reply {
                xid: call.xid,
                outcome,
            };
            rpc::write_record(&mut self.writer, &reply.to_bytes())?;
            if let Some(event) = event {
                return Ok(Some(event));
            }
        }
    }

    fn answer(&mut self, call: &Call) -> (Outcome, Option<Event>) {
        let served = match (call.program, call.version) {
            (rpc::MOUNT_PROGRAM, rpc::MOUNT_VERSION) => self.mount(call),
            (rpc::NFS_PROGRAM, rpc::NFS_VERSION) => self.nfs(call),
            (rpc::MOUNT_PROGRAM | rpc::NFS_PROGRAM, _) => {
                return (Outcome::ProgramMismatch { low: 3, high: 3 }, None);
            }
            _ => return (Outcome::ProgramUnavailable, None),
        };
        match served {
            Ok(Some((results, event))) => (Outcome::Success(results), event),
            Ok(None) => (Outcome::ProcedureUnavailable, None),
            // Arguments that could not be read: RPC's answer is
            // `GARBAGE_ARGS`, which carries nothing more.
            Err(_) => (Outcome::GarbageArguments, None),
        }
    }

    /// The mount program: the export's path, or an errno.
    fn mount(&self, call: &Call) -> Result<Option<(Vec<u8>, Option<Event>)>> {
        let path = mount::take_args(&call.arguments)?;
        Ok(match call.procedure {
            procedure::NULL => Some((Vec::new(), None)),
            mount::MNT if path == self.export => Some((
                mount::ok(&Handle(ROOT.to_vec())),
                Some(Event::Mounted(path)),
            )),
            mount::MNT => Some((mount::failure(status::ACCES), None)),
            mount::UMNT => Some((Vec::new(), Some(Event::Unmounted))),
            _ => None,
        })
    }

    /// The NFS program: each procedure over the files in memory.
    fn nfs(&mut self, call: &Call) -> Result<Option<(Vec<u8>, Option<Event>)>> {
        let arguments = &call.arguments;
        let served = match call.procedure {
            procedure::NULL => (Vec::new(), None),
            procedure::LOOKUP => {
                let (_, name) = procedure::take_dir_args(arguments)?;
                if let Some(bytes) = self.files.get(&name) {
                    let stamp = Stamp {
                        length: bytes.len() as u64,
                        modified: self.written.at(&name),
                    };
                    let found = self.handles.of(&name);
                    (
                        procedure::handle_ok(&found, procedure::LOOKUP, Some(stamp)),
                        None,
                    )
                } else {
                    (
                        procedure::put_failure(status::NOENT, procedure::LOOKUP),
                        None,
                    )
                }
            }
            procedure::CREATE => {
                let (_, name) = procedure::take_dir_args(arguments)?;
                self.files.insert(name.clone(), Vec::new());
                self.written.touch(&name);
                let created = self.handles.of(&name);
                let results = procedure::handle_ok(&created, procedure::CREATE, None);
                (results, Some(Event::Created(name)))
            }
            procedure::WRITE => {
                let (file, offset, data) = procedure::take_write_args(arguments)?;
                self.write(&file, offset, data)
            }
            procedure::COMMIT => {
                let file = procedure::take_commit_args(arguments)?;
                self.commit(&file)
            }
            procedure::READ => {
                let (file, offset, count) = procedure::take_read_args(arguments)?;
                self.read(&file, offset, count)
            }
            procedure::READDIR => {
                procedure::take_readdir_args(arguments)?;
                let names = self.files.keys().map(String::as_str);
                (procedure::readdir_ok(names), Some(Event::Listed))
            }
            procedure::RENAME => {
                let (from, to) = procedure::take_rename_args(arguments)?;
                self.rename(&from, &to)
            }
            procedure::REMOVE => {
                let (_, name) = procedure::take_dir_args(arguments)?;
                self.written.forget(&name);
                self.handles.forget(&name);
                if self.files.remove(&name).is_some() {
                    (procedure::remove_ok(), Some(Event::Removed(name)))
                } else {
                    (
                        procedure::put_failure(status::NOENT, procedure::REMOVE),
                        None,
                    )
                }
            }
            _ => return Ok(None),
        };
        Ok(Some(served))
    }

    fn write(&mut self, file: &Handle, offset: u64, data: &[u8]) -> (Vec<u8>, Option<Event>) {
        let name = self.handles.name(file).unwrap_or_default();
        let Some(bytes) = self.files.get_mut(&name) else {
            return (
                procedure::put_failure(status::STALE, procedure::WRITE),
                None,
            );
        };
        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        // Past what is held in memory, or more than a count says: too big.
        let end = start.checked_add(data.len()).filter(|end| *end <= MAX_BODY);
        let (Some(end), Ok(count)) = (end, u32::try_from(data.len())) else {
            return (procedure::put_failure(status::FBIG, procedure::WRITE), None);
        };
        if bytes.len() < end {
            bytes.resize(end, 0);
        }
        if let Some(region) = bytes.get_mut(start..end) {
            region.copy_from_slice(data);
        }
        self.written.touch(&name);
        (
            procedure::write_ok(count, VERIFIER),
            Some(Event::Written(name, offset, data.len())),
        )
    }

    /// `COMMIT`: the file handed up where its name may arrive, never a sent
    /// file under the name it is written as beside its target.
    fn commit(&self, file: &Handle) -> (Vec<u8>, Option<Event>) {
        let name = self.handles.name(file).unwrap_or_default();
        if !self.files.contains_key(&name) {
            let stale = procedure::put_failure(status::STALE, procedure::COMMIT);
            return (stale, None);
        }
        let arrived = may_arrive(&name).then(|| self.arrived(&name));
        (procedure::commit_ok(VERIFIER), arrived)
    }

    /// `RENAME`: `from` renamed to `to`, replacing a file lying there, as
    /// RFC 1813 has it; a sent file renamed into place handed up.
    fn rename(&mut self, from: &str, to: &str) -> (Vec<u8>, Option<Event>) {
        let Some(bytes) = self.files.remove(from) else {
            let gone = procedure::put_failure(status::NOENT, procedure::RENAME);
            return (gone, None);
        };
        self.files.insert(to.to_string(), bytes);
        self.written.forget(from);
        self.written.touch(to);
        self.handles.renamed(from, to);
        let arrived = (is_unfinished(from) && may_arrive(to)).then(|| self.arrived(to));
        (procedure::rename_ok(), arrived)
    }

    /// The file `name` as it arrived.
    fn arrived(&self, name: &str) -> Event {
        let bytes = self.files.get(name).cloned().unwrap_or_default();
        let origin = format!("nfs://{}{}/{name}", self.peer, self.export);
        Event::Committed(Taken::new(origin, bytes))
    }

    fn read(&self, file: &Handle, offset: u64, count: u32) -> (Vec<u8>, Option<Event>) {
        let name = self.handles.name(file).unwrap_or_default();
        let Some(bytes) = self.files.get(&name) else {
            return (procedure::put_failure(status::STALE, procedure::READ), None);
        };
        let start = usize::try_from(offset)
            .unwrap_or(usize::MAX)
            .min(bytes.len());
        let end = start.saturating_add(count as usize).min(bytes.len());
        let eof = end == bytes.len();
        (
            procedure::read_ok(bytes.get(start..end).unwrap_or_default(), eof),
            Some(Event::Read(name)),
        )
    }
}

/// What every write and commit here is verified with: one server, one
/// incarnation.
const VERIFIER: [u8; 8] = *b"xmip-nfs";
