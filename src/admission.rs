//! What the queue manager demands of a client before it connects it, as a
//! channel's `SSLCIPH` and `SSLCAUTH` and a queue manager's `CONNAUTH`
//! demand it: TLS from the first byte, a client certificate its anchors
//! take, and a user and password.
//!
//! Where the queue manager plays Xmip's side it links no authenticator
//! (ADR-0019, amendment 2026-11-01): it is handed what a node's receives
//! are — the TLS the node terminates with (`transport::Guard`), which
//! verifies a client's chain and writes what it proved under the names the
//! identity gates read, and the check that proves a login
//! ([`net::login::Check`]), the password gate's in a node and the one login
//! a test presents in a test. A client the check does not admit, or that
//! presents no login where one is demanded, is refused at `MQCONN` with
//! `2035`, `MQRC_NOT_AUTHORIZED`, as IBM MQ refuses it.

use std::net::TcpStream;

use net::login::{Check, Offer};
use transport::error::Result;

use crate::security_parameters;
use crate::wire::Wire;

/// What a queue manager demands before it connects a client.
#[derive(Clone, Default)]
pub struct Admission {
    /// The TLS every connection speaks from its first byte; in the clear
    /// where `None`.
    #[cfg(feature = "tls")]
    guard: Option<transport::Guard>,
    /// The check a login is asked of, where one is demanded.
    check: Option<Check>,
}

/// Who a client proved to be.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Admitted {
    /// What the handshake proved of its certificate, under the names the
    /// identity gates read; empty where it presented none.
    pub observed: Vec<(String, String)>,
    /// The name it indicated in its hello (SNI), where it spoke TLS and
    /// indicated one: what IBM MQ chooses a channel's certificate by.
    pub indicated: Option<String>,
    /// The user its login was admitted as, where it presented one the
    /// check admitted.
    pub user: Option<String>,
}

impl Admission {
    /// Connecting any client in the clear: a channel with no `CipherSpec`,
    /// a queue manager that checks no login.
    #[must_use]
    pub fn open() -> Self {
        Self::default()
    }

    /// Speaking TLS as `guard` does, from the first byte: a channel that
    /// names a `CipherSpec`, and verifies a client's certificate where the
    /// guard was built to.
    #[cfg(feature = "tls")]
    #[must_use]
    pub fn guarded_by(mut self, guard: transport::Guard) -> Self {
        self.guard = Some(guard);
        self
    }

    /// Demanding a login `check` admits.
    #[must_use]
    pub fn checking(mut self, check: Check) -> Self {
        self.check = Some(check);
        self
    }

    /// `tcp`, answered in TLS where it is demanded, and what the handshake
    /// proved of the client.
    ///
    /// # Errors
    ///
    /// Where the handshake fails: a client in the clear, one offering no
    /// suite the channel's `CipherSpec` means, or one presenting no
    /// certificate the anchors take where one is demanded.
    #[cfg_attr(
        not(feature = "tls"),
        expect(
            clippy::unused_self,
            clippy::unnecessary_wraps,
            reason = "the guard and the failed handshake are the tls feature's; the signature is \
                      one for both builds"
        )
    )]
    pub fn answer(&self, tcp: TcpStream) -> Result<(Wire, Admitted)> {
        #[cfg(feature = "tls")]
        let tcp = match &self.guard {
            Some(guard) => return answered(guard, tcp),
            None => tcp,
        };
        Ok((Wire::Plain(tcp), Admitted::default()))
    }

    /// The user of the login `record` presents, where the check admits it.
    ///
    /// # Errors
    ///
    /// Where the record cannot be read.
    pub fn identified(&self, record: &[u8]) -> Result<Option<String>> {
        let offered = security_parameters::decode(record)?;
        let admits = self
            .check
            .as_ref()
            .is_none_or(|check| check(&Offer::Password(offered)));
        Ok(admits.then(|| offered.user.to_string()))
    }

    /// Whether a client that proved `admitted` is connected: always, where
    /// no login is demanded.
    #[must_use]
    pub fn admits(&self, admitted: &Admitted) -> bool {
        self.check.is_none() || admitted.user.is_some()
    }
}

/// `tcp` answered in TLS as `guard` speaks it, and what its handshake
/// proved of the client and the name it indicated.
#[cfg(feature = "tls")]
fn answered(guard: &transport::Guard, tcp: TcpStream) -> Result<(Wire, Admitted)> {
    let (answered, observed) = guard.answer(tcp)?;
    let admitted = Admitted {
        observed,
        indicated: tls::peer::indicated(&answered.conn),
        user: None,
    };
    Ok((Wire::Answered(Box::new(answered)), admitted))
}

impl std::fmt::Debug for Admission {
    /// What is demanded, never the check.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut demands = f.debug_struct("Admission");
        #[cfg(feature = "tls")]
        demands.field("guarded", &self.guard.is_some());
        demands.field("checking", &self.check.is_some()).finish()
    }
}
