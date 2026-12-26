//! What a Location guards its channel with, and what it presents on it
//! (ADR-0033, amendment 2026-12-03; ADR-0019 clause 3).
//!
//! **TLS from the first byte**, as IBM MQ speaks it on a channel that
//! names a `CipherSpec` (`SSLCIPH`): the Location names the same in
//! `cipher_spec`, and Xmip's TLS offers the suites it means alone
//! ([`CipherSpec`]), checks the queue manager's certificate against the
//! operating system's trust store for `tls_name` or the address's host, and
//! indicates the channel's name (`server_name.rs`) so a queue manager that
//! presents a certificate per channel presents the channel's own.
//!
//! **The identity presented** is the one the runtime resolved
//! ([`transport::Presenting`]): a certificate under `mutual-tls` — a
//! Party's, or Xmip's own where nothing names one — presented when the
//! queue manager asks in the handshake; a password under `password`, or the
//! Location's own secret for its `user`, presented in the user
//! identification record (`security_parameters.rs`). Each secret is read as
//! the connection is made and kept no longer. A password and a Party's
//! certificate are presented inside TLS alone, so a Location presenting one
//! on a channel that names no `CipherSpec` is refused as its node starts;
//! Xmip's own certificate is presented where the channel speaks TLS.

use std::time::Duration;

#[cfg(feature = "tls")]
use transport::Frame;
use transport::error::{Result, TransportError};
use transport::presenting::{logged_in, without_user};
use transport::{Channel, Login, Presenting, Whose, socket};

#[cfg(feature = "tls")]
use crate::cipher_spec::CipherSpec;
use crate::declaration::{CIPHER_SPEC, SETTINGS, USER};
use crate::wire::Wire;

/// What a Location guards its channel with and presents on it.
#[derive(Clone, Debug, Default)]
pub struct Protection {
    /// The TLS its channel speaks; in the clear where `None`.
    guard: Option<Guarding>,
    /// The user its own secret is the password of.
    user: Option<String>,
    /// The identity it presents, its secrets read at each connection.
    presenting: Option<Presenting>,
}

cfg_select! {
    feature = "tls" => {
        /// The TLS a channel speaks: Xmip's TLS narrowed to the suites its
        /// `CipherSpec` means and indicating the channel, built once.
        type Guarding = tls::ClientSettings;
    }
    _ => {
        /// A build that carries no TLS guards no channel.
        #[derive(Clone, Debug)]
        enum Guarding {}
    }
}

impl Protection {
    /// In the clear, presenting nothing: a channel that names no
    /// `CipherSpec`.
    #[must_use]
    pub fn clear() -> Self {
        Self::default()
    }

    /// The Location's own secret presented as the password of `user`.
    #[must_use]
    pub fn for_user(mut self, user: Option<String>) -> Self {
        self.user = user;
        self
    }

    /// Guarded by TLS of `cipher_spec`, checked as `settings` check, and
    /// indicating `channel`'s name as IBM MQ writes it, or the host's where
    /// `channel` is `None` (`outbound_sni = "host_name"`).
    ///
    /// # Errors
    ///
    /// Permanent: a channel IBM MQ cannot indicate, or, with no trust
    /// given, an operating system's trust store that cannot be read.
    #[cfg(feature = "tls")]
    pub fn guarded(
        mut self,
        cipher_spec: &CipherSpec,
        settings: &tls::ClientSettings,
        channel: Option<&str>,
    ) -> Result<Self> {
        let indicated = channel.map(crate::server_name::of_channel).transpose()?;
        let offering = settings.offering(&cipher_spec.offered()?)?;
        self.guard = Some(match indicated {
            Some(indicated) => offering.indicating(&indicated)?,
            None => offering,
        });
        Ok(self)
    }

    /// Whether its channel speaks TLS.
    #[must_use]
    pub const fn is_guarded(&self) -> bool {
        self.guard.is_some()
    }

    /// Presenting `presenting`, checked as the node starts.
    ///
    /// # Errors
    ///
    /// Permanent, in words: a password or a Party's certificate presented
    /// on a channel in the clear, or the Location's own secret with no
    /// `user` to present it for.
    pub fn presenting(mut self, presenting: Presenting) -> Result<Self> {
        if self.guard.is_none() {
            let certificate = presenting
                .certificate()
                .filter(|_| *presenting.whose() != Whose::Xmip);
            if let Some(held) = presenting.password().or(certificate) {
                return Err(TransportError::permanent(format!(
                    "the secret '{}' ({}) goes inside the channel's TLS alone, and this \
                     Location's channel speaks in the clear: name the CipherSpec its channel \
                     names (SSLCIPH) in \"{}\"",
                    held.secured().name(),
                    presenting.whose(),
                    CIPHER_SPEC.name
                )));
            }
        }
        if let Some(password) = presenting.password()
            && password.value().is_none()
            && self.user.is_none()
        {
            return Err(without_user(password, USER.name));
        }
        self.presenting = Some(presenting);
        Ok(self)
    }

    /// The user and password the user identification record presents,
    /// read now; `None` where no password is presented.
    ///
    /// # Errors
    ///
    /// Where the secret cannot be read, or is no password.
    pub fn login(&self) -> Result<Option<Login>> {
        let Some(presenting) = self.presenting.as_ref().filter(|p| p.password().is_some()) else {
            return Ok(None);
        };
        let own = Login::new(self.user.clone().unwrap_or_default(), String::new());
        logged_in(&own, Some(presenting), &self.channel(), SETTINGS.technology).map(Some)
    }

    /// The channel a presenter is told: protected where it speaks TLS.
    #[must_use]
    pub const fn channel(&self) -> Channel {
        Channel::protected_if(self.guard.is_some())
    }

    /// A connection to `server`, guarded where the channel speaks TLS: the
    /// certificate presented read now.
    ///
    /// # Errors
    ///
    /// Where `server` cannot be reached, the certificate cannot be read,
    /// or TLS cannot start.
    pub fn wire(&self, server: &str, timeout: Option<Duration>) -> Result<Wire> {
        let tcp = socket::connect_tcp(server, timeout)?;
        let Some(guard) = &self.guard else {
            return Ok(Wire::Plain(tcp));
        };
        guarding(guard, self.presenting.as_ref(), server, tcp)
    }
}

cfg_select! {
    feature = "tls" => {
        /// `tcp` to `server` in the channel's TLS, presenting the
        /// certificate `presenting` names, read now.
        fn guarding(
            guard: &Guarding,
            presenting: Option<&Presenting>,
            server: &str,
            tcp: std::net::TcpStream,
        ) -> Result<Wire> {
            let framed = presenting.and_then(|presenting| presenting.framed(Frame::Certificate));
            let settings = match framed {
                Some((held, form)) => {
                    let channel = Channel::protected();
                    let certificate = held.said(form, "", &channel, SETTINGS.technology)?;
                    guard.presenting(certificate.bytes())?
                }
                None => guard.clone(),
            };
            let host = net::authority::host_of(server);
            Ok(Wire::Guarded(Box::new(settings.client(host, tcp)?)))
        }
    }
    _ => {
        /// Never called: a build without TLS holds no guard.
        fn guarding(
            guard: &Guarding,
            _presenting: Option<&Presenting>,
            _server: &str,
            _tcp: std::net::TcpStream,
        ) -> Result<Wire> {
            match *guard {}
        }
    }
}

/// The refusal of a `CipherSpec` by a build that carries no TLS.
#[cfg(not(feature = "tls"))]
#[must_use]
pub fn without_tls() -> TransportError {
    TransportError::permanent(format!(
        "\"{}\" needs the ibm-mq transport built with its tls feature",
        CIPHER_SPEC.name
    ))
}

#[cfg(test)]
#[cfg(feature = "tls")]
mod tests {
    use std::assert_matches;
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::time::Duration;

    use context::property::{TLS_HANDSHAKE_VERIFIED, TLS_PEER_VERIFIED};
    use transport::secured::Kept;
    use transport::{Configured, Guard, Transport};
    use xcore::SecretKind;

    use super::*;
    use crate::cipher_spec::CipherSpec;
    use crate::{Admission, Admitted, Event, IbmMqTransport, QueueManager};

    const CHANNEL: &str = "XMIP.SVRCONN";
    const TLS13: &str = "TLS_AES_256_GCM_SHA384";
    const WAIT: Duration = Duration::from_secs(5);

    /// The queue manager's certificate and the Party's, each its anchor and
    /// its secret's one PEM text, and the secrets a Location reads: the
    /// Party's certificate and password, and a stranger's certificate.
    struct Held {
        manager: (String, String),
        party: (String, String),
        password: String,
        kept: Arc<Kept>,
    }

    fn held() -> Held {
        let party = tls::fixture::signed("party-x");
        let stranger = tls::fixture::signed("party-x");
        let password = Kept::drawn();
        let kept = Arc::new(Kept::default());
        kept.set("party-x.tls", SecretKind::Certificate, &party.1);
        kept.set("party-x.mqcsp", SecretKind::Password, &password);
        kept.set("stranger.tls", SecretKind::Certificate, &stranger.1);
        kept.set("wrong.mqcsp", SecretKind::Password, &Kept::drawn());
        Held {
            manager: tls::fixture::signed("localhost"),
            party,
            password,
            kept,
        }
    }

    /// The Party's `send` identities, its certificate's secret and its
    /// password's named: the certificate in the handshake, the password in
    /// the user identification record.
    fn party(held: &Held, certificate: &str, password: Option<&str>) -> Presenting {
        let tls = (Frame::Certificate, "CN=party-x", certificate);
        let login = password.map(|name| (Frame::Login, "xmip", name));
        let identities: Vec<_> = std::iter::once(tls).chain(login).collect();
        held.kept.party("party-x", &identities)
    }

    /// A queue manager speaking TLS of `suites` alone, demanding a client
    /// certificate the Party's anchor takes, and checking `xmip`'s login
    /// where `login`.
    fn admission(held: &Held, suites: &[&str], login: bool) -> Admission {
        let secret = held.manager.1.as_bytes();
        let identity = tls::Identity::from_pem(secret, secret, held.party.0.as_bytes())
            .expect("the queue manager's identity")
            .offering(tls::Suites::named(suites).expect("spoken"));
        let guard = Guard::new(Arc::new(identity.server().expect("verifying clients")));
        let admission = Admission::open().guarded_by(guard);
        if login {
            return admission.checking(net::login::only("xmip", held.password.clone()));
        }
        admission
    }

    /// A Location on `CHANNEL` guarded by `cipher_spec`, checking the queue
    /// manager's certificate for `localhost`, presenting `presenting`.
    fn guarded(held: &Held, cipher_spec: &str, presenting: Option<Presenting>) -> Protection {
        let checked = tls::ClientSettings::anchored(held.manager.0.as_bytes())
            .expect("anchored")
            .named("localhost");
        let spec = CipherSpec::named(cipher_spec).expect("spoken");
        let guarded = Protection::clear()
            .guarded(&spec, &checked, Some(CHANNEL))
            .expect("guarded");
        match presenting {
            Some(presenting) => guarded.presenting(presenting).expect("presented"),
            None => guarded,
        }
    }

    /// What a Location `protection` guards was answered putting one message,
    /// and what the queue manager `admission` demands saw: who it admitted
    /// and what was done, or why it took no conversation.
    fn exchange(
        protection: Protection,
        admission: Admission,
    ) -> (Result<()>, Result<(Admitted, Vec<Event>)>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bound");
        let address = listener.local_addr().expect("an address").to_string();
        let near = IbmMqTransport::new(address, "QM1", "ORDERS")
            .on_channel(CHANNEL)
            .timing_out_after(WAIT)
            .protected(protection);
        let sending = std::thread::spawn(move || near.send("ORDERS", b"order"));
        let served = QueueManager::new("QM1")
            .with_queue("ORDERS")
            .admitting(admission)
            .accept(&listener, Some(WAIT))
            .and_then(|mut session| {
                let mut events = Vec::new();
                while let Some(event) = session.next_event()? {
                    events.push(event);
                }
                Ok((session.admitted().clone(), events))
            });
        (sending.join().expect("the sender"), served)
    }

    #[test]
    fn a_partys_certificate_and_password_in_tls_1_3_are_admitted_on_the_channels_name() {
        let held = held();
        let presenting = party(&held, "party-x.tls", Some("party-x.mqcsp"));
        let (sent, served) = exchange(
            guarded(&held, TLS13, Some(presenting)),
            admission(&held, &[TLS13], true),
        );
        sent.expect("put");
        let (admitted, events) = served.expect("served");
        assert_eq!(admitted.user.as_deref(), Some("xmip"));
        assert_eq!(
            admitted.indicated.as_deref(),
            Some("xmip2e-svrconn.chl.mq.ibm.com")
        );
        let verified = (
            TLS_PEER_VERIFIED.to_string(),
            TLS_HANDSHAKE_VERIFIED.to_string(),
        );
        assert!(admitted.observed.contains(&verified), "{admitted:?}");
        assert!(events.iter().any(|event| matches!(event, Event::Put(_))));
    }

    #[test]
    fn a_tls_1_2_cipher_spec_presents_xmips_own_certificate_to_a_manager_checking_no_login() {
        let held = held();
        let xmip = held.kept.xmip("node-1", "party-x.tls");
        let ecdsa = "ECDHE_ECDSA_AES_256_GCM_SHA384";
        let (sent, served) = exchange(
            guarded(&held, ecdsa, Some(xmip)),
            admission(&held, &["TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"], false),
        );
        sent.expect("put");
        let (admitted, _) = served.expect("served");
        assert!(!admitted.observed.is_empty(), "the certificate was proven");
        assert_eq!(admitted.user, None);
    }

    #[test]
    fn a_wrong_password_and_none_where_one_is_demanded_are_refused_with_2035_in_words() {
        let held = held();
        let wrong = party(&held, "party-x.tls", Some("wrong.mqcsp"));
        let (sent, served) = exchange(
            guarded(&held, TLS13, Some(wrong)),
            admission(&held, &[TLS13], true),
        );
        let refused = sent.expect_err("2035");
        assert!(refused.message.contains("MQRC 2035"), "{refused}");
        assert!(refused.message.contains("the user 'xmip'"), "{refused}");
        assert!(!refused.retryable);
        let (admitted, events) = served.expect("served");
        assert_eq!(admitted.user, None);
        assert!(events.contains(&Event::Refused(2035)), "{events:?}");
        let none = party(&held, "party-x.tls", None);
        let (sent, _) = exchange(
            guarded(&held, TLS13, Some(none)),
            admission(&held, &[TLS13], true),
        );
        let refused = sent.expect_err("2035");
        assert!(refused.message.contains("presents none of"), "{refused}");
    }

    #[test]
    fn a_stranger_certificate_none_and_another_cipher_spec_are_refused_in_the_handshake() {
        let held = held();
        let stranger = party(&held, "stranger.tls", Some("party-x.mqcsp"));
        let cases = [
            guarded(&held, TLS13, Some(stranger)),
            guarded(&held, TLS13, None),
            guarded(
                &held,
                "TLS_AES_128_GCM_SHA256",
                Some(party(&held, "party-x.tls", None)),
            ),
        ];
        for protection in cases {
            let (sent, served) = exchange(protection, admission(&held, &[TLS13], true));
            let refused = sent.expect_err("refused");
            assert!(
                refused.message.contains("did not take this Location's TLS"),
                "{refused}"
            );
            assert_matches!(served, Err(_), "the queue manager took no conversation");
        }
    }

    #[test]
    fn a_location_in_the_clear_and_a_manager_in_the_clear_each_say_what_the_other_speaks() {
        let held = held();
        let (sent, served) = exchange(Protection::clear(), admission(&held, &[TLS13], false));
        let refused = sent.expect_err("in the clear");
        assert!(
            refused.message.contains("did not answer in the clear"),
            "{refused}"
        );
        assert!(refused.message.contains("\"cipher_spec\""), "{refused}");
        assert_matches!(served, Err(_));
        let (sent, served) = exchange(guarded(&held, TLS13, None), Admission::open());
        let refused = sent.expect_err("in TLS");
        assert!(
            refused.message.contains("did not take this Location's TLS"),
            "{refused}"
        );
        assert_matches!(served, Err(_));
    }

    #[test]
    fn a_password_or_a_partys_certificate_in_the_clear_is_refused_as_the_node_starts() {
        let held = held();
        let refused = Protection::clear()
            .presenting(party(&held, "party-x.tls", Some("party-x.mqcsp")))
            .expect_err("in the clear");
        assert!(refused.message.contains("speaks in the clear"), "{refused}");
        assert!(refused.message.contains("\"cipher_spec\""), "{refused}");
        assert_matches!(
            Protection::clear().presenting(party(&held, "party-x.tls", None)),
            Err(_),
            "a Party's certificate"
        );
        let xmip = held.kept.xmip("node-1", "party-x.tls");
        let clear = Protection::clear()
            .presenting(xmip)
            .expect("Xmip's own, unpresented");
        assert_eq!(clear.login().expect("read"), None);
        let own = held.kept.presenting("party-x.mqcsp");
        let in_tls = guarded(&held, TLS13, None);
        let refused = in_tls.clone().presenting(own.clone()).expect_err("no user");
        assert!(refused.message.contains("\"user\""), "{refused}");
        let login = in_tls
            .for_user(Some("xmip".to_string()))
            .presenting(own)
            .expect("its user")
            .login()
            .expect("read now")
            .expect("a login");
        assert_eq!(
            (login.user.as_str(), login.password.as_str()),
            ("xmip", held.password.as_str())
        );
    }
}
