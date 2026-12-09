#![forbid(unsafe_code)]
// It reads bytes a Party sent: ONC RPC records and their XDR.
#![warn(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

//! Streams that arrive as files on an NFS export. One file is one Stream,
//! its name kept beside it.
//!
//! NFS is the drop directory that is already mounted on every Unix box in
//! the building: an export on a server, a path a producer writes into and
//! an integrator reads out of. What is spoken here is NFS version 3 over
//! ONC RPC on TCP (RFC 1813, RFC 5531) — the mount program for the root
//! handle, then `CREATE`, `WRITE`, `COMMIT` and `RENAME` to put a Stream on
//! the export, `READDIR`, `LOOKUP`, `READ` and `REMOVE` to take what is
//! there, each call naming its caller in `AUTH_UNIX`. A Receive Location
//! mounts, lists and hands each file back unread, read a `READ` at a time
//! as the runtime asks and removed only when its receive cycle accepted it
//! ([`connection`]); a refused file is left where it lies and not received
//! again while the length and modification time a `LOOKUP` gives it are
//! unchanged; a file a send is still writing is passed over. A Send
//! Location writes and commits each Message's file beside its target and
//! renames it into place once whole and kept ([`placing`]; ADR-0024,
//! amendment 2026-12-05), named as the file family names one
//! (`transport::file_name`; amendment 2026-12-02): the name it was received
//! under, else its `name` pattern or the identifier.
//! [`Session`] is one client's worth of server over one export in memory,
//! the far end a test stands up (ADR-0051); no Location accepts clients
//! through it. The mount program
//! is spoken on the NFS port itself, which is where a server that answers
//! both on one port has it and where this crate's own far end has it; the
//! portmapper that would find a mount daemon elsewhere is not spoken.
//!
//! NFS has artifacts and no locking — the lock manager is another program
//! — so [`Transport::claims`] answers [`NoNativeClaim`], ADR-0024 clause
//! 5: a producer writes to a temporary name and renames, as this crate's
//! Send Location does, or a Location waits for a listing to stop changing.
//!
//! The origin URI carries what the server knew: `nfs://server/export/name`.
//! A Send Location names the empty target, its server and export; a test or
//! a tool names `nfs://host:2049/export/name`, or a name alone there.
//!
//! **Built with its `declaration` feature alone** the crate is
//! [`declaration`].

#[cfg(feature = "default")]
pub mod attributes;
#[cfg(feature = "default")]
pub mod client;
#[cfg(feature = "default")]
pub mod connection;
#[cfg(feature = "declaration")]
pub mod declaration;
#[cfg(feature = "default")]
pub mod mount;
#[cfg(feature = "default")]
pub mod placing;
#[cfg(feature = "default")]
pub mod procedure;
#[cfg(feature = "default")]
pub mod rpc;
#[cfg(feature = "default")]
pub mod session;
#[cfg(feature = "default")]
pub mod status;
#[cfg(feature = "default")]
pub mod xdr;

#[cfg(feature = "default")]
use std::{net::TcpListener, time::Duration};

#[cfg(feature = "default")]
pub use attributes::{Owner, Stamp};
#[cfg(feature = "default")]
pub use client::Client;
#[cfg(feature = "default")]
pub use connection::Connection;
#[cfg(feature = "default")]
use declaration::DELETE_AFTER_RETRIEVE;
#[cfg(feature = "default")]
use net::Target;
#[cfg(feature = "default")]
pub use procedure::Handle;
#[cfg(feature = "default")]
pub use rpc::Unix;
#[cfg(feature = "default")]
pub use session::{Event, Session};
#[cfg(feature = "default")]
use transport::claim::{Claimant, may_arrive};
#[cfg(feature = "default")]
use transport::error::{Result, protocol_error};
#[cfg(feature = "default")]
use transport::file_name::Naming;
#[cfg(feature = "default")]
use transport::listening::{Accepting, Listening};
#[cfg(feature = "default")]
use transport::loopback::{FarEnd, LOOPBACK_TIMEOUT, Loopback};
#[cfg(feature = "default")]
use transport::{ArrivalIdentity, arrival_identity::file_owner, socket, taken::Taken};
#[cfg(feature = "default")]
use transport::{
    Arrived, Configured, Directions, NoNativeClaim, NodeStart, Pool, Refused, ResourceClaim,
    Transport,
};
#[cfg(feature = "default")]
use xcore::settings::{Read, Settings};

#[cfg(feature = "default")]
#[derive(Clone, Debug)]
pub struct NfsTransport {
    server: String,
    export: String,
    /// How a send names the file it writes: its Location's `name` pattern.
    naming: Naming,
    /// Who a send's file beside its target names: the node once it is
    /// given one ([`Configured::on_node`]), this process before.
    claimant: Claimant,
    /// Who each call says it comes from, in `AUTH_UNIX`.
    caller: Unix,
    delete_after_retrieve: bool,
    timeout: Option<Duration>,
    /// The connections a send writes on and a receive reads on, each export
    /// mounted on each once, kept per server and shared with what a receive
    /// handed back.
    writers: Pool<Connection>,
    /// The files this Location refused and left where they lie, each with
    /// its stamp; the node process's, so a node started again receives
    /// them once more. Cloned, the transport shares it.
    refused: Refused<String, Stamp>,
}

#[cfg(feature = "default")]
impl NfsTransport {
    /// Speak to the server at `server` — `host:2049` — about `export`,
    /// as root on a machine called `xmip` until [`Self::presenting`].
    #[must_use]
    pub fn new(server: impl Into<String>, export: impl Into<String>) -> Self {
        Self {
            server: server.into(),
            export: export.into(),
            naming: Naming::default(),
            claimant: Claimant::process(),
            caller: Unix::default(),
            delete_after_retrieve: DELETE_AFTER_RETRIEVE,
            timeout: None,
            writers: Pool::new(),
            refused: Refused::default(),
        }
    }

    /// Say each call comes from `caller`, in `AUTH_UNIX`.
    #[must_use]
    pub fn presenting(mut self, caller: Unix) -> Self {
        self.caller = caller;
        self
    }

    /// Leave accepted files in place rather than removing them.
    #[must_use]
    pub const fn leaving_files(mut self) -> Self {
        self.delete_after_retrieve = false;
        self
    }

    /// Connect to the server.
    ///
    /// # Errors
    /// Where the server could not be reached.
    pub fn connect(&self) -> Result<Client> {
        Client::connect(&self.server, self.caller.clone(), self.timeout)
    }

    /// Bind as the far end clients connect to, and report the address.
    ///
    /// # Errors
    /// Where the address is taken, malformed, or not permitted.
    pub fn bind(&self) -> Result<(TcpListener, String)> {
        socket::bind_tcp(&self.server)
    }

    /// Accept one client on an already-bound listener, serving this
    /// transport's export.
    ///
    /// # Errors
    /// Where the connection could not be accepted.
    pub fn accept_one(&self, listener: &TcpListener) -> Result<Session> {
        Session::accept(listener, &self.export, self.timeout)
    }

    /// Where a target names the server, export and file itself —
    /// `nfs://host:2049/export/name` — or is a name alone on this
    /// transport's export; the empty target, a Send Location's, names the
    /// export alone.
    fn resolve<'a>(&'a self, target: &'a str) -> Result<(&'a str, String, &'a str)> {
        match Target::under(Self::SCHEMES, target).map(|named| (named.authority(), named.path())) {
            Some((server, path)) => {
                let (export, name) = path
                    .rsplit_once('/')
                    .filter(|(export, name)| !export.is_empty() && !name.is_empty())
                    .ok_or_else(|| {
                        protocol_error(format!("{target:?} is not nfs://host/export/name"))
                    })?;
                Ok((server, format!("/{export}"), name))
            }
            None if target.contains('/') => Err(protocol_error(format!(
                "{target:?} is not a name on {}",
                self.export
            ))),
            None => Ok((&self.server, self.export.clone(), target)),
        }
    }
}

#[cfg(feature = "default")]
impl Transport for NfsTransport {
    fn name(&self) -> &'static str {
        "nfs"
    }

    fn directions(&self) -> Directions {
        Directions::BOTH
    }

    fn arrivals(&self) -> transport::Arrivals {
        transport::Arrivals::Ordered("a receive lists again what is not yet told")
    }

    fn waiting(&self) -> transport::Waiting {
        transport::Waiting::Polled("a receive lists the export and returns")
    }

    /// Every file on the export but one a send is still writing beside its
    /// target ([`may_arrive`]), listed on the connection kept for the
    /// server — the export mounted on the first receive — and handed back
    /// unread: each body looks the file up on its first read and reads it a
    /// `READ` at a time as the runtime asks; `Accepted` removes it
    /// (`REMOVE`) unless the transport was told to leave files, `Refused`
    /// leaves it and it is not listed again while its length and
    /// modification time stay as they were — asked of the server with a
    /// `LOOKUP` for a refused name only — and `Failed` leaves it for the
    /// next receive.
    fn receive_up_to(&self, most: usize) -> Result<Vec<Arrived>> {
        self.writers.exchange(
            self.server.as_str(),
            || self.connect().map(Connection::new),
            |connection| {
                let (root, names) = connection.with(|client| {
                    let root = client.root(&self.export)?;
                    let mut names = client.list(&root)?;
                    names.retain(|name| may_arrive(name));
                    let names = self.refused.sift(
                        names,
                        |name| name,
                        |name| client.stamp(&root, name).ok().flatten(),
                    );
                    // Who owns each, as its attributes say: a `LOOKUP` each.
                    let owned: Vec<(String, Option<Owner>)> = names
                        .into_iter()
                        .take(most)
                        .map(|name| {
                            let owner = client.owner(&root, &name).ok().flatten();
                            (name, owner)
                        })
                        .collect();
                    Ok((root, owned))
                })?;
                Ok(names
                    .into_iter()
                    .map(|(name, owner)| {
                        let origin = format!("nfs://{}{}/{name}", self.server, self.export);
                        let remove = self.delete_after_retrieve;
                        let owned = owner.map_or_else(Vec::new, |owner| {
                            file_owner(owner.uid, owner.gid, owner.mode)
                        });
                        connection
                            .arrival(origin, (&root, name), remove, &self.refused)
                            .observing_all(owned)
                    })
                    .collect())
            },
        )
    }

    fn sending(&self) -> transport::Sending {
        transport::Sending::Streamed("each WRITE carries the next piece of the body as it is read")
    }

    /// The file put in place on the connection kept for the server, the
    /// export mounted on it once ([`Client::place`]), named as the Message
    /// says ([`Naming::placed`]) or as a test or a tool sending bytes it
    /// holds named it. The mount is not given back per file: `UMNT` only
    /// tells the server's list of mounts, and the connection keeps using it.
    fn send_from(&self, target: &str, outgoing: transport::Outgoing<'_>) -> Result<()> {
        let (server, export, path) = self.resolve(target)?;
        let name = self
            .naming
            .placed(&outgoing, path, "", &format!("{server}{export}"))?;
        self.writers.exchange(
            server,
            || Client::connect(server, self.caller.clone(), self.timeout).map(Connection::new),
            |connection| {
                connection.with(|client| client.place(&export, &self.claimant, &name, &outgoing))
            },
        )
    }

    fn holds_back(&self) -> Option<&'static str> {
        Some("the file is written beside its target and renamed into place once kept")
    }

    fn claims(&self) -> Option<&dyn ResourceClaim> {
        Some(&NoNativeClaim)
    }
}

#[cfg(feature = "default")]
impl Configured for NfsTransport {
    const SETTINGS: &'static Settings = declaration::SETTINGS;
    const SCHEMES: &'static [&'static str] = declaration::SCHEMES;

    fn timeout_kept(&mut self) -> Option<&mut dyn transport::configured::TimeoutKept> {
        Some(&mut self.timeout)
    }

    /// The empty target: the export the Location's settings name, on the
    /// server its address names (ADR-0024, amendment 2026-12-02).
    fn own_target(_address: &str) -> &str {
        transport::destination::OWN
    }

    fn configured(address: &str, settings: &Read) -> Result<Self> {
        let id = |name: &str, fallback: u32| {
            settings.optional_integer(name).map_or(Ok(fallback), |id| {
                u32::try_from(id)
                    .map_err(|e| protocol_error(format!("{name} {id} is not 32 bits: {e}")))
            })
        };
        let unix = Unix::default();
        let caller = Unix {
            machine: settings
                .optional_text("machine")
                .map_or(unix.machine, str::to_string),
            uid: id("uid", unix.uid)?,
            gid: id("gid", unix.gid)?,
        };
        let mut transport = Self::new(address, settings.text("export")).presenting(caller);
        if settings.optional_boolean("delete_after_retrieve") == Some(false) {
            transport = transport.leaving_files();
        }
        transport.naming = Naming::read(settings);
        Ok(transport)
    }

    /// The node a send's file beside its target names, as the file family
    /// names it (`transport::claim::Claimant::of`).
    fn on_node(mut self, node: &NodeStart) -> Result<Self> {
        self.claimant = Claimant::of(node);
        Ok(self)
    }
}

#[cfg(feature = "default")]
impl NfsTransport {
    /// Both ends on this machine: an ephemeral local port, one export the
    /// pair agrees on, the loopback timeout on every read.
    #[must_use]
    pub fn loopback() -> Self {
        Self::new("127.0.0.1:0", "/probe").timing_out_after(LOOPBACK_TIMEOUT)
    }
}

#[cfg(feature = "default")]
impl Accepting for NfsTransport {
    fn take_one(self, listener: &TcpListener) -> Result<Taken> {
        // The client keeps its connection, and its mount, for the next file.
        self.accept_one(listener)?
            .next_store()?
            .ok_or_else(|| protocol_error("the client closed without committing"))
    }
}

#[cfg(feature = "default")]
impl Loopback for NfsTransport {
    fn arrival_identity(&self) -> ArrivalIdentity {
        ArrivalIdentity::Unnamed(
            "a file names no sender: its owner and mode, as the share says, travel beside it",
        )
    }

    fn far_end(&self) -> Result<Box<dyn FarEnd>> {
        Ok(Box::new(Listening::new(self.clone(), self.bind()?)))
    }

    /// The one file the pair puts on the export.
    fn send_to(&self, address: &str, payload: &[u8]) -> Result<()> {
        Self::new(address, &self.export)
            .timing_out_after(LOOPBACK_TIMEOUT)
            .send("probe.bin", payload)
    }
}

#[cfg(test)]
#[expect(
    clippy::indexing_slicing,
    reason = "a test indexes what it built: a panic there is the test's failure"
)]
mod tests {
    use super::*;
    use std::assert_matches;
    use std::collections::BTreeMap;
    use transport::payload::edge_payloads;
    use xcore::settings::Applies;

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    #[test]
    fn nfs_declares_its_settings_and_reads_through_them() {
        use xcore::settings::Given;
        assert_eq!(NfsTransport::SETTINGS.problems(), Vec::<String>::new());
        let text = |name: &str, value: &str| (name.to_string(), Given::Text(value.to_string()));
        let given = [
            text("export", "/srv/in"),
            ("delete_after_retrieve".to_string(), Given::Boolean(false)),
            ("uid".to_string(), Given::Integer(1000)),
            text("timeout", "2s"),
        ];
        let built = NfsTransport::open("files:2049", Applies::Receive, &given).expect("built");
        assert_eq!(built.export, "/srv/in");
        assert!(!built.delete_after_retrieve);
        assert_eq!(built.caller.uid, 1000);
        assert_eq!(built.caller.gid, 0);
        assert_eq!(built.caller.machine, Unix::default().machine);
        assert_eq!(built.timeout, Some(secs(2)));
        let Err(refused) = NfsTransport::open("files:2049", Applies::Send, &given[2..]) else {
            panic!("export is required");
        };
        assert!(
            refused.message.contains("\"export\""),
            "{}",
            refused.message
        );
    }

    #[test]
    fn the_loopback_commits_one_file_and_takes_it() {
        let pair = NfsTransport::loopback();
        let arrived = pair.round(b"UNA:+.? '").expect("round");
        assert_eq!(arrived.bytes, b"UNA:+.? '");
        assert!(arrived.origin_uri.starts_with("nfs://127.0.0.1:"));
        assert!(arrived.origin_uri.ends_with("/probe/probe.bin"));
        let long: Vec<u8> = (0..200_000u32).map(|n| (n % 251) as u8).collect();
        assert_eq!(pair.round(&long).expect("chunks").bytes, long);
        assert_eq!(pair.name(), "nfs");
        assert_eq!(pair.directions(), Directions::BOTH);
        assert!(pair.claims().is_some(), "files are artifacts");
    }

    #[test]
    fn the_loopback_returns_the_edge_payloads_whole() {
        let pair = NfsTransport::loopback();
        assert_matches!(pair.ceiling(), None);
        for (name, payload) in edge_payloads() {
            assert_matches!(pair.refuses(&payload), None, "{name}");
            let arrived = pair.round(&payload).expect(name);
            assert_eq!(arrived.bytes, payload, "{name}");
        }
    }

    /// Two Messages sent to one Location land as two files on its export,
    /// each under the name it was received under, and one carrying none
    /// under the Location's pattern, as the file family names a file; held
    /// bytes sent to the Location's own target name nothing, and are
    /// refused before the server is reached.
    #[test]
    fn each_message_is_written_under_its_own_name_on_the_export() {
        use transport::file_name::received_as;
        use xcore::settings::Given;
        let far_end = NfsTransport::new("127.0.0.1:0", "/orders").timing_out_after(secs(2));
        let (listener, address) = far_end.bind().expect("binding");
        let text = |name: &str, value: &str| (name.to_string(), Given::Text(value.to_string()));
        let given = [
            text("export", "/orders"),
            text("name", "order-{message}.edi"),
        ];
        let location = format!("nfs://{address}");
        let near = NfsTransport::open(&location, Applies::Send, &given)
            .expect("built")
            .timing_out_after(secs(2));
        let refused = near
            .send(NfsTransport::own_target(&location), b"held")
            .expect_err("names nothing");
        assert!(refused.message.contains("names no file"), "{refused}");
        let message = "0199f0a1-7c2e";
        let sender = std::thread::spawn(move || {
            for name in [Some("1.edi"), Some("2.edi"), None] {
                let context = received_as(name);
                let body = name.unwrap_or("patterned").as_bytes();
                let outgoing = transport::Outgoing::held(body).carrying(&context);
                near.send_from(
                    NfsTransport::own_target(&location),
                    outgoing.of_message(message),
                )?;
            }
            Ok::<_, transport::TransportError>(())
        });
        let mut session = far_end.accept_one(&listener).expect("accepting");
        let stored: Vec<Taken> = (0..3)
            .map(|_| session.next_store().expect("stored").expect("one"))
            .collect();
        sender.join().expect("thread").expect("sent");
        let patterned = format!("order-{message}.edi");
        let expected = [
            ("1.edi", "1.edi"),
            ("2.edi", "2.edi"),
            (patterned.as_str(), "patterned"),
        ];
        for (taken, (name, bytes)) in stored.iter().zip(expected) {
            let written = format!("/orders/{name}");
            assert!(taken.origin_uri.ends_with(&written), "{}", taken.origin_uri);
            assert_eq!(taken.bytes, bytes.as_bytes());
        }
        assert_eq!(session.files().len(), 3, "none written over another");
    }

    #[test]
    fn a_receive_mounts_lists_reads_and_removes_each_file() {
        let far_end = NfsTransport::new("127.0.0.1:0", "/orders").timing_out_after(secs(2));
        let (listener, address) = far_end.bind().expect("binding");
        let receiver = std::thread::spawn(move || {
            // Two transports, so two connections: each keeps its own.
            let first = NfsTransport::new(address.clone(), "/orders")
                .timing_out_after(secs(2))
                .receive()?
                .into_iter()
                .map(Arrived::taken)
                .collect::<Result<Vec<_>>>()?;
            let again = NfsTransport::new(address, "/orders")
                .leaving_files()
                .timing_out_after(secs(2))
                .receive()?
                .into_iter()
                .map(Arrived::taken)
                .collect::<Result<Vec<_>>>()?;
            Ok::<_, transport::TransportError>((first, again))
        });
        let mut files = BTreeMap::new();
        files.insert("1.edi".to_string(), b"UNA:+.? '".to_vec());
        files.insert("2.bin".to_string(), vec![0xff, 0x00]);
        let mut session = far_end
            .accept_one(&listener)
            .expect("accepting")
            .with_files(files.clone());
        let mut events = Vec::new();
        while let Some(event) = session.next_event().expect("event") {
            events.push(event);
        }
        assert_eq!(events[0], Event::Mounted("/orders".to_string()));
        assert_eq!(events[1], Event::Listed);
        assert_eq!(events[2], Event::Read("1.edi".to_string()));
        assert_eq!(events[3], Event::Removed("1.edi".to_string()));
        assert!(
            !events.contains(&Event::Unmounted),
            "the export kept mounted"
        );
        assert!(session.files().is_empty(), "removed after read");
        let mut session = far_end
            .accept_one(&listener)
            .expect("again")
            .with_files(files);
        while session.next_event().expect("event").is_some() {}
        assert_eq!(session.files().len(), 2, "left in place");
        let (first, again) = receiver.join().expect("thread").expect("receiving");
        assert_eq!(first.len(), 2);
        assert_eq!(first[0].bytes, b"UNA:+.? '");
        assert!(first[0].origin_uri.ends_with("/orders/1.edi"));
        assert_eq!(first[1].bytes, [0xff, 0x00]);
        assert_eq!(again.len(), 2);
    }

    #[test]
    fn a_failed_file_stays_on_the_export_and_an_accepted_one_is_removed() {
        let far_end = NfsTransport::new("127.0.0.1:0", "/orders").timing_out_after(secs(2));
        let (listener, address) = far_end.bind().expect("binding");
        let long: Vec<u8> = (0..300_000u32).map(|n| (n % 251) as u8).collect();
        let expected = long.clone();
        let receiver = std::thread::spawn(move || {
            let near = NfsTransport::new(address, "/orders").timing_out_after(secs(2));
            let first = transport::arrived::one_arrival(near.receive()?, "listed")?;
            assert!(first.defers());
            // Who owns it travels beside it, as the export's attributes say.
            assert!(
                first
                    .observed()
                    .contains(&("file.mode".to_string(), "0644".to_string())),
                "{:?}",
                first.observed()
            );
            let (_, mut body, acknowledgement) = first.into_parts();
            let mut read = Vec::new();
            std::io::Read::read_to_end(&mut body, &mut read).expect("reading");
            drop(body);
            acknowledgement.acknowledge(transport::Verdict::Failed)?;
            let again = transport::arrived::one_arrival(near.receive()?, "listed again")?;
            let taken = again.taken()?;
            Ok::<_, transport::TransportError>((read, taken, near.receive()?.len()))
        });
        let files = BTreeMap::from([("1.bin".to_string(), long)]);
        let mut session = far_end
            .accept_one(&listener)
            .expect("accepting")
            .with_files(files);
        let mut events = Vec::new();
        while let Some(event) = session.next_event().expect("event") {
            events.push(event);
        }
        let (read, taken, after) = receiver.join().expect("thread").expect("receiving");
        assert_eq!(read, expected, "read in chunks to its end");
        assert_eq!(taken.bytes, expected);
        assert_eq!(after, 0, "accepted, so not listed again");
        let removed = Event::Removed("1.bin".to_string());
        assert_eq!(
            events.iter().filter(|event| **event == removed).count(),
            1,
            "the failed read removed nothing: {events:?}"
        );
        assert!(session.files().is_empty(), "removed once accepted");
    }

    #[test]
    fn a_refused_file_stays_unlisted_while_unchanged_and_written_again_arrives_again() {
        let far_end = NfsTransport::new("127.0.0.1:0", "/orders").timing_out_after(secs(2));
        let (listener, address) = far_end.bind().expect("binding");
        let receiver = std::thread::spawn(move || {
            let near = NfsTransport::new(address, "/orders").timing_out_after(secs(2));
            let first = transport::arrived::one_arrival(near.receive()?, "listed")?;
            first.refused(transport::Refusal::Unidentified)?;
            let unchanged = near.receive()?.len();
            near.send("1.bin", b"written again")?;
            let again = transport::arrived::one_arrival(near.receive()?, "written again")?;
            let (_, mut body, acknowledgement) = again.into_parts();
            let mut read = Vec::new();
            std::io::Read::read_to_end(&mut body, &mut read).expect("reading");
            drop(body);
            acknowledgement.acknowledge(transport::Verdict::Refused(
                transport::Refusal::Unidentified,
            ))?;
            Ok::<_, transport::TransportError>((unchanged, read, near.receive()?.len()))
        });
        let files = BTreeMap::from([("1.bin".to_string(), b"refused".to_vec())]);
        let mut session = far_end
            .accept_one(&listener)
            .expect("accepting")
            .with_files(files);
        let mut events = Vec::new();
        while let Some(event) = session.next_event().expect("event") {
            events.push(event);
        }
        let (unchanged, read, after) = receiver.join().expect("thread").expect("receiving");
        assert_eq!(unchanged, 0, "the refused file lies there unchanged");
        assert_eq!(read, b"written again", "written again, a new arrival");
        assert_eq!(after, 0, "refused again, and unchanged since");
        assert!(
            !events
                .iter()
                .any(|event| matches!(event, Event::Removed(_))),
            "{events:?}"
        );
        assert_eq!(
            session
                .files()
                .get("1.bin")
                .expect("the refused file lies there"),
            b"written again"
        );
    }

    #[test]
    fn a_thousand_files_mount_once_and_a_connection_the_server_closed_is_replaced() {
        const SENDS: usize = 1000;
        let far_end = NfsTransport::new("127.0.0.1:0", "/orders").timing_out_after(secs(5));
        let (listener, address) = far_end.bind().expect("binding");
        let near = NfsTransport::new(address, "/orders").timing_out_after(secs(5));
        let sending = near.clone();
        let sender = std::thread::spawn(move || {
            for n in 0..SENDS {
                sending.send(&format!("{n}.edi"), n.to_string().as_bytes())?;
            }
            sending.send("last.edi", b"after the close")
        });
        let mut session = far_end.accept_one(&listener).expect("accepting");
        let (mut mounts, mut created, mut written, mut stored) = (0, 0, 0, 0);
        while stored < SENDS {
            match session.next_event().expect("serving").expect("one") {
                Event::Mounted(_) => mounts += 1,
                Event::Created(_) => created += 1,
                Event::Written(..) => written += 1,
                Event::Committed(file) => {
                    assert_eq!(file.bytes, stored.to_string().as_bytes());
                    stored += 1;
                }
                other => panic!("a send does no {other:?}"),
            }
        }
        assert_eq!(mounts, 1, "the export is mounted once on a connection");
        assert_eq!((created, written), (SENDS, SENDS), "one CREATE, one WRITE");
        drop(session);
        let mut again = far_end.accept_one(&listener).expect("a new connection");
        let last = again.next_store().expect("store").expect("one");
        assert_eq!(last.bytes, b"after the close");
        sender.join().expect("thread").expect("sending");
        assert_eq!(near.writers.opened(), 2);
    }

    #[test]
    fn a_thousand_receives_mount_once_and_a_connection_the_server_closed_is_replaced() {
        const RECEIVES: usize = 1000;
        let far_end = NfsTransport::new("127.0.0.1:0", "/orders").timing_out_after(secs(5));
        let (listener, address) = far_end.bind().expect("binding");
        let near = NfsTransport::new(address, "/orders").timing_out_after(secs(5));
        let (go, going) = std::sync::mpsc::channel();
        let receiver = std::thread::spawn(move || {
            for _ in 0..RECEIVES {
                assert!(near.receive()?.is_empty());
            }
            // A send on the same kept connection says the receives are done.
            near.send("received.edi", b"received")?;
            going.recv().expect("go");
            Ok::<_, transport::TransportError>((near.receive()?, near.writers.opened()))
        });
        let mut session = far_end.accept_one(&listener).expect("accepting");
        let marker = session.next_store().expect("served").expect("the marker");
        assert_eq!(marker.bytes, b"received");
        drop(session);
        go.send(()).expect("went");
        let mut again = far_end.accept_one(&listener).expect("accepting");
        while again.next_event().expect("served").is_some() {}
        let (arrived, opened) = receiver.join().expect("thread").expect("received");
        assert!(arrived.is_empty());
        assert_eq!(opened, 2);
    }

    #[test]
    fn the_wrong_export_a_missing_file_and_a_bad_target_are_refused() {
        let far_end = NfsTransport::new("127.0.0.1:0", "/orders").timing_out_after(secs(2));
        let (listener, address) = far_end.bind().expect("binding");
        let sender = std::thread::spawn(move || {
            let near = NfsTransport::new(address.clone(), "/orders").timing_out_after(secs(2));
            let wrong = near.send(&format!("nfs://{address}/elsewhere/x"), b"x");
            let mut client = near.connect()?;
            let root = client.mount("/orders")?;
            let missing = client.lookup(&root, "nothing");
            let gone = client.remove(&root, "nothing");
            let bad = near.send("a/b", b"x");
            client.unmount("/orders")?;
            Ok::<_, transport::TransportError>((wrong, missing, gone, bad))
        });
        for _ in 0..2 {
            let mut session = far_end.accept_one(&listener).expect("accepting");
            while session.next_event().expect("event").is_some() {}
        }
        let (wrong, missing, gone, bad) = sender.join().expect("thread").expect("ran");
        let wrong = wrong.expect_err("not exported");
        assert!(wrong.message.contains("access denied"), "{wrong}");
        assert!(
            missing
                .expect_err("no such file")
                .message
                .contains("no such file")
        );
        assert!(!gone.expect_err("no such file").retryable);
        assert!(!bad.expect_err("not a name").retryable);
        assert_eq!(
            far_end
                .resolve("nfs://h:2049/srv/orders/1.edi")
                .expect("full"),
            ("h:2049", "/srv/orders".to_string(), "1.edi")
        );
        assert_eq!(
            far_end.resolve("1.edi").expect("name"),
            ("127.0.0.1:0", "/orders".to_string(), "1.edi")
        );
        assert_matches!(far_end.resolve("nfs://h:2049/only"), Err(_));
    }

    #[test]
    fn another_program_or_version_is_answered_as_the_rpc_says() {
        let far_end = NfsTransport::new("127.0.0.1:0", "/orders").timing_out_after(secs(2));
        let (listener, address) = far_end.bind().expect("binding");
        let caller = std::thread::spawn(move || {
            let stream = socket::connect_tcp(&address, Some(secs(2))).expect("connect");
            let (mut reader, mut writer) = socket::split(stream).expect("split");
            let mut answers = Vec::new();
            for (program, version, procedure) in [
                (100_000, 2, 0),
                (rpc::NFS_PROGRAM, 4, 0),
                (rpc::NFS_PROGRAM, 3, 99),
                (rpc::NFS_PROGRAM, 3, procedure::NULL),
            ] {
                let call = rpc::Call {
                    xid: procedure + 1,
                    program,
                    version,
                    procedure,
                    caller: None,
                    arguments: Vec::new(),
                };
                rpc::write_record(&mut writer, &call.to_bytes(&Unix::default())).expect("call");
                let record = rpc::read_record(&mut reader, 1024)
                    .expect("reply")
                    .expect("one");
                answers.push(rpc::Reply::from_bytes(&record).expect("reply").outcome);
            }
            answers
        });
        let mut session = far_end.accept_one(&listener).expect("accepting");
        while session.next_event().expect("event").is_some() {}
        assert_eq!(
            caller.join().expect("thread"),
            [
                rpc::Outcome::ProgramUnavailable,
                rpc::Outcome::ProgramMismatch { low: 3, high: 3 },
                rpc::Outcome::ProcedureUnavailable,
                rpc::Outcome::Success(Vec::new()),
            ]
        );
    }
}
