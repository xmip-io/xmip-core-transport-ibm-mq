//! What a client did, as the queue manager here answered it
//! (`manager.rs`): what a test reads to know what crossed the wire.

use transport::Taken;

/// What the client did, as [`crate::Session::next_event`] reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// The client connected as this queue manager.
    Connected,
    /// The client opened this queue.
    Opened(String),
    /// The client put one message; here is what it put.
    Put(Taken),
    /// The client got from this queue, or found it empty.
    Got(String),
    /// The client committed its unit of work: what it got is gone.
    Committed,
    /// The client backed out its unit of work, or its connection broke:
    /// what it got is back on its queue.
    BackedOut,
    /// The client closed a handle.
    Closed,
    /// The client disconnected.
    Disconnected,
    /// The client was refused with this reason.
    Refused(u32),
}
