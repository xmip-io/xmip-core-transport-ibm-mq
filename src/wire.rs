//! What a conversation with a queue manager travels on: the socket, or
//! TLS over it from the connection's first byte, as IBM MQ guards a
//! channel that names a `CipherSpec` — the client's side or the queue
//! manager's. Either is read and written the one way, so the segments
//! above it never ask which.

use std::io::{Read, Write};
use std::net::TcpStream;

/// A connection to or from a queue manager.
#[derive(Debug)]
pub enum Wire {
    /// In the clear: a channel that names no `CipherSpec`.
    Plain(TcpStream),
    /// TLS, as the client that connected.
    #[cfg(feature = "tls")]
    Guarded(Box<tls::Guarded>),
    /// TLS, as the queue manager that answered.
    #[cfg(feature = "tls")]
    Answered(Box<tls::GuardedServer>),
}

impl Wire {
    /// The socket under it: what its waits are set on and what a pool
    /// looks at.
    #[must_use]
    pub fn socket(&self) -> &TcpStream {
        match self {
            Self::Plain(socket) => socket,
            #[cfg(feature = "tls")]
            Self::Guarded(guarded) => &guarded.sock,
            #[cfg(feature = "tls")]
            Self::Answered(answered) => &answered.sock,
        }
    }

    /// Whether it is TLS.
    #[must_use]
    pub const fn guarded(&self) -> bool {
        !matches!(self, Self::Plain(_))
    }
}

impl Drop for Wire {
    /// TLS ends with `close_notify` (RFC 8446 section 6.1), so the far end
    /// reads the conversation's end as one and not as a cut; as far as the
    /// socket takes it at once, since the far end may be gone or stopped
    /// reading. A drop never waits: the socket is made nonblocking first,
    /// and where it cannot be, nothing is written.
    fn drop(&mut self) {
        match self {
            Self::Plain(_) => {}
            #[cfg(feature = "tls")]
            Self::Guarded(guarded) => {
                guarded.conn.send_close_notify();
                if guarded.sock.set_nonblocking(true).is_ok() {
                    while guarded.conn.wants_write()
                        && matches!(guarded.conn.write_tls(&mut guarded.sock), Ok(1..))
                    {
                    }
                }
            }
            #[cfg(feature = "tls")]
            Self::Answered(answered) => {
                answered.conn.send_close_notify();
                if answered.sock.set_nonblocking(true).is_ok() {
                    while answered.conn.wants_write()
                        && matches!(answered.conn.write_tls(&mut answered.sock), Ok(1..))
                    {
                    }
                }
            }
        }
    }
}

impl Read for Wire {
    fn read(&mut self, into: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(socket) => socket.read(into),
            #[cfg(feature = "tls")]
            Self::Guarded(guarded) => guarded.read(into),
            #[cfg(feature = "tls")]
            Self::Answered(answered) => answered.read(into),
        }
    }
}

impl Write for Wire {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(socket) => socket.write(bytes),
            #[cfg(feature = "tls")]
            Self::Guarded(guarded) => guarded.write(bytes),
            #[cfg(feature = "tls")]
            Self::Answered(answered) => answered.write(bytes),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Plain(socket) => socket.flush(),
            #[cfg(feature = "tls")]
            Self::Guarded(guarded) => guarded.flush(),
            #[cfg(feature = "tls")]
            Self::Answered(answered) => answered.flush(),
        }
    }
}
