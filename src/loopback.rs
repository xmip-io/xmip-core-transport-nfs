//! Both ends of the `nfs` technology on one machine (ADR-0051): one
//! client's worth of server over one export, taking the one file, and the
//! near end that puts it.

use std::net::TcpListener;

use transport::error::{Result, protocol_error};
use transport::listening::{Accepting, Listening};
use transport::loopback::{FarEnd, LOOPBACK_TIMEOUT, Loopback};
use transport::{ArrivalIdentity, Configured, Transport, taken::Taken};

use crate::NfsTransport;

impl NfsTransport {
    /// Both ends on this machine: an ephemeral local port, one export the
    /// pair agrees on, the loopback timeout on every read.
    #[must_use]
    pub fn loopback() -> Self {
        Self::new("127.0.0.1:0", "/probe").timing_out_after(LOOPBACK_TIMEOUT)
    }
}

impl Accepting for NfsTransport {
    fn take_one(self, listener: &TcpListener) -> Result<Taken> {
        // The client keeps its connection, and its mount, for the next file.
        self.accept_one(listener)?
            .next_store()?
            .ok_or_else(|| protocol_error("the client closed without committing"))
    }
}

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
