//! A sent file put in place on an NFS export: created beside its target
//! under a name no receive takes, written and committed, and renamed over
//! it (`RENAME`, which replaces a file lying there) once whole and kept, as
//! the file family puts every sent file in place
//! (`transport::claim::Claimant::place`; ADR-0024 clause 5, amendment
//! 2026-12-05). A reader at the far end, Xmip's receive or a Party's own
//! poller, finds the target as it was or whole, never in between. Until
//! 2026-12-05 a send created its target's name and wrote into it, so a
//! poller could take it half written and a send that failed left a part
//! under the real name (open problem 297).
//!
//! A send that fails removes what it wrote. Where the connection broke
//! first, the file stays under the mark (open problem 299).

use transport::Outgoing;
use transport::claim::{Claimant, Placing};
use transport::error::Result;

use crate::client::Client;
use crate::procedure::Handle;

impl Client {
    /// `outgoing`'s body put in place as `name` at the root of `export`,
    /// mounted on the first ask on this connection ([`Client::root`]):
    /// written beside it under the name `claimant` gives, and renamed over
    /// it once whole, committed and kept ([`Outgoing::kept`]).
    ///
    /// # Errors
    /// Where the export could not be mounted, the body could not be read,
    /// the Ledger did not keep it, or the server refused a step; the target
    /// is left as it was.
    pub fn place(
        &mut self,
        export: &str,
        claimant: &Claimant,
        name: &str,
        outgoing: &Outgoing<'_>,
    ) -> Result<()> {
        let root = self.root(export)?;
        claimant.place(
            name,
            &mut Beside {
                client: self,
                root: &root,
                outgoing,
            },
            || outgoing.kept(),
        )
    }
}

/// A send's file on the export: the connection it is written over, the
/// directory it is written in, and the body it is written from.
struct Beside<'c, 'r, 'o, 'b> {
    client: &'c mut Client,
    root: &'r Handle,
    outgoing: &'o Outgoing<'b>,
}

impl Placing for Beside<'_, '_, '_, '_> {
    /// Created, written a `WRITE` at a time as the body is read, and
    /// committed.
    fn write(&mut self, written: &str) -> Result<()> {
        let file = self.client.create(self.root, written)?;
        self.client.write_all(&file, self.outgoing)
    }

    fn replace(&mut self, written: &str, target: &str) -> Result<()> {
        self.client.rename(self.root, written, target)
    }

    fn discard(&mut self, written: &str) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the send already failed and says so; a file the remove leaves stays \
                      under the mark, open problem 299"
        )]
        let _ = self.client.remove(self.root, written);
    }
}

#[cfg(test)]
#[expect(
    clippy::indexing_slicing,
    reason = "a test indexes what it built: a panic there is the test's failure"
)]
mod tests {
    use std::assert_matches;
    use std::collections::BTreeMap;
    use std::time::Duration;

    use transport::claim::{SENDING, is_unfinished};
    use transport::taken::Taken;
    use transport::{Arrived, Configured as _, Outgoing, Transport, TransportError};

    use crate::{Event, NfsTransport};

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    /// Open problem 297, 2026-12-05: a send created its target's name and
    /// wrote into it, so a reader could take it half written. It is written
    /// beside the target, committed and renamed over it, the file lying
    /// there replaced; the far end hands up the file under its name as it
    /// is renamed into place, never the name it was written and committed
    /// under, and a send that fails leaves the target as it was and nothing
    /// beside it.
    #[test]
    fn a_sent_file_is_renamed_into_place_whole_or_not_at_all() {
        let far_end = NfsTransport::new("127.0.0.1:0", "/orders").timing_out_after(secs(2));
        let (listener, address) = far_end.bind().expect("binding");
        let near = NfsTransport::new(address, "/orders").timing_out_after(secs(2));
        assert_matches!(near.holds_back(), Some(_));
        let sender = std::thread::spawn(move || {
            near.send("1.edi", b"UNB new")?;
            let short = Outgoing::new(100_000, || Ok(Box::new(&b"UNB"[..])));
            Ok::<_, TransportError>(near.send_from("1.edi", short).is_err())
        });
        let files = BTreeMap::from([("1.edi".to_string(), b"UNB old".to_vec())]);
        let mut session = far_end
            .accept_one(&listener)
            .expect("accepting")
            .with_files(files);
        let mut events = Vec::new();
        while let Some(event) = session.next_event().expect("serving") {
            events.push(event);
        }
        assert!(
            sender.join().expect("thread").expect("sent"),
            "the short one"
        );
        let committed: Vec<&Taken> = (events.iter())
            .filter_map(|event| match event {
                Event::Committed(taken) => Some(taken),
                _ => None,
            })
            .collect();
        assert_eq!(committed.len(), 1, "{events:?}");
        assert!(committed[0].origin_uri.ends_with("/orders/1.edi"));
        assert_eq!(committed[0].bytes, b"UNB new");
        let created: Vec<&String> = (events.iter())
            .filter_map(|event| match event {
                Event::Created(name) if is_unfinished(name) => Some(name),
                _ => None,
            })
            .collect();
        assert_eq!(created.len(), 2, "each send beside its target: {events:?}");
        assert!(created[0].starts_with(&format!("1.edi{SENDING}process-")));
        let left = session.files();
        assert_eq!(left.keys().collect::<Vec<_>>(), ["1.edi"], "{left:?}");
        assert_eq!(left["1.edi"], b"UNB new");
    }

    /// A receive passes over a file a send is still writing beside its
    /// target, and leaves it where it lies.
    #[test]
    fn a_receive_passes_over_a_file_not_yet_in_place() {
        let far_end = NfsTransport::new("127.0.0.1:0", "/orders").timing_out_after(secs(2));
        let (listener, address) = far_end.bind().expect("binding");
        let receiver = std::thread::spawn(move || {
            (NfsTransport::new(address, "/orders").timing_out_after(secs(2)))
                .receive()?
                .into_iter()
                .map(Arrived::taken)
                .collect::<transport::error::Result<Vec<_>>>()
        });
        let writing = format!("2.edi{SENDING}process-1.0.1");
        let files = BTreeMap::from([
            ("1.edi".to_string(), b"UNB whole".to_vec()),
            (writing.clone(), b"UNB ha".to_vec()),
        ]);
        let mut session = far_end
            .accept_one(&listener)
            .expect("accepting")
            .with_files(files);
        while session.next_event().expect("serving").is_some() {}
        let taken = receiver.join().expect("thread").expect("received");
        assert_eq!(taken.len(), 1, "{taken:?}");
        assert!(taken[0].origin_uri.ends_with("/orders/1.edi"));
        let left: Vec<&String> = session.files().keys().collect();
        assert_eq!(left, [&writing], "left where it lies");
    }
}
