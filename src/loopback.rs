//! Both ends of the `ibm-mq` technology on one machine (ADR-0051): the
//! queue manager stood up at the server address, taking the one put, and
//! the near end that makes it.

use std::net::TcpListener;

use transport::error::{Result, protocol_error};
use transport::listening::{Accepting, Listening};
use transport::loopback::{FarEnd, LOOPBACK_TIMEOUT, Loopback};
use transport::{ArrivalIdentity, Configured, Taken, Transport};

use crate::{DEFAULT_MAX_MESSAGE, IbmMqTransport};

impl IbmMqTransport {
    /// Both ends on this machine: the queue manager stands up on an
    /// ephemeral local port with one queue, the loopback timeout on both
    /// sides.
    #[must_use]
    pub fn loopback() -> Self {
        Self::new("127.0.0.1:0", "QM1", "ORDERS").timing_out_after(LOOPBACK_TIMEOUT)
    }
}

impl Accepting for IbmMqTransport {
    fn take_one(self, listener: &TcpListener) -> Result<Taken> {
        let mut session = self.accept_one(listener, &[])?;
        let put = session
            .next_put()?
            .ok_or_else(|| protocol_error("connected, but nothing was put"))?;
        // The client's send is not over until its close and disconnect are
        // answered; a queue manager that hangs up after the put aborts them.
        while session.next_event()?.is_some() {}
        Ok(put)
    }
}

impl Loopback for IbmMqTransport {
    fn arrival_identity(&self) -> ArrivalIdentity {
        ArrivalIdentity::Unnamed(
            "the queue manager delivers it: its UserIdentifier says who put it",
        )
    }

    /// `MAXMSGL` as MQ ships it: four mebibytes, what the two sides agree
    /// on when neither says otherwise.
    fn ceiling(&self) -> Option<usize> {
        Some(DEFAULT_MAX_MESSAGE as usize)
    }

    fn far_end(&self) -> Result<Box<dyn FarEnd>> {
        Ok(Box::new(Listening::new(self.clone(), self.bind()?)))
    }

    fn send_to(&self, address: &str, payload: &[u8]) -> Result<()> {
        let near = Self::new(address, &self.queue_manager, &self.queue).on_channel(&self.channel);
        match self.timeout {
            Some(timeout) => near.timing_out_after(timeout),
            None => near,
        }
        .send(&self.queue, payload)
    }
}
