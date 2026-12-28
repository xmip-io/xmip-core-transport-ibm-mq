//! An IBM MQ Location built from what it is configured with, its
//! declaration read through (`declaration.rs`; ADR-0064, amendments
//! 2026-09-26 and 2026-11-26).

use transport::destination;
use transport::error::Result;
use transport::{Configured, Presenting};
use xcore::settings::{Read, Settings};

use crate::declaration::{self, BACKOUT_QUEUE, CIPHER_SPEC, DEFAULT_WAIT, USER};
use crate::{IbmMqTransport, Protection};

impl Configured for IbmMqTransport {
    const SETTINGS: &'static Settings = declaration::SETTINGS;
    const SCHEMES: &'static [&'static str] = declaration::SCHEMES;
    /// A certificate in the channel's TLS, and a login's password in the
    /// user identification record (`protection.rs`).
    const FRAMES: &'static [transport::Frame] =
        &[transport::Frame::Certificate, transport::Frame::Login];
    /// The Location's own secret is the password of its `user`, in the
    /// user identification record.
    const OWN: &'static [transport::Form] = &[transport::Form::new(transport::Frame::Login, "")];

    /// The queue manager and queue settings: the address names only the
    /// listener.
    fn own_target(_address: &str) -> &str {
        destination::OWN
    }

    fn timeout_kept(&mut self) -> Option<&mut dyn transport::configured::TimeoutKept> {
        Some(&mut self.timeout)
    }

    fn configured(address: &str, settings: &Read) -> Result<Self> {
        let channel = settings.text("channel");
        let user = settings.optional_text(USER.name).map(str::to_string);
        let protection = guarded(Protection::clear().for_user(user), settings, channel)?;
        Ok(Self::new(
            address,
            settings.text("queue_manager"),
            settings.text("queue"),
        )
        .on_channel(channel)
        .waiting(settings.optional_duration("wait").unwrap_or(DEFAULT_WAIT))
        .setting_aside(settings.optional_text(BACKOUT_QUEUE.name))
        .persisting(transport::configured::persistent(settings))
        .protected(protection))
    }

    /// The identity the runtime resolved, kept and its secrets read at each
    /// connection.
    fn presenting(mut self, presenting: Presenting) -> Result<Self> {
        self.protection = self.protection.presenting(presenting)?;
        Ok(self)
    }
}

cfg_select! {
    feature = "tls" => {
        /// `protection` guarded by the `CipherSpec` the Location names,
        /// checked for `tls_name` where it names one and indicating the
        /// channel's name unless `outbound_sni` says the host's; in the
        /// clear where it names none.
        fn guarded(protection: Protection, settings: &Read, channel: &str) -> Result<Protection> {
            let Some(named) = settings.optional_text(CIPHER_SPEC.name) else {
                return Ok(protection);
            };
            let cipher_spec = crate::cipher_spec::CipherSpec::named(named)?;
            let native = tls::ClientSettings::native();
            let checked = match settings.optional_text(transport::TLS_NAME.name) {
                Some(name) => native.named(name),
                None => native,
            };
            let sni = settings.optional_text(declaration::OUTBOUND_SNI.name);
            let indicated = sni != Some(declaration::SNI_HOST_NAME);
            protection.guarded(&cipher_spec, &checked, indicated.then_some(channel))
        }
    }
    _ => {
        /// In the clear; a `CipherSpec` refused, since this build carries
        /// no TLS.
        fn guarded(protection: Protection, settings: &Read, _channel: &str) -> Result<Protection> {
            match settings.optional_text(CIPHER_SPEC.name) {
                Some(_) => Err(crate::protection::without_tls()),
                None => Ok(protection),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::QueueManager;
    use crate::declaration::DEFAULT_CHANNEL;
    use std::time::Duration;
    use transport::{Transport, socket};
    use xcore::settings::{Applies, Given, given};

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    #[test]
    fn ibm_mq_declares_its_settings_and_reads_through_them() {
        IbmMqTransport::SETTINGS.assert_sound();
        let receiving = [
            given("queue_manager", "QM1"),
            given("queue", "ORDERS"),
            given("timeout", "15s"),
        ];
        let built =
            IbmMqTransport::open("mq.example:1414", Applies::Receive, &receiving).expect("built");
        assert_eq!(built.queue_manager, "QM1");
        assert_eq!(built.queue, "ORDERS");
        assert_eq!(built.channel, DEFAULT_CHANNEL);
        assert_eq!(built.timeout, Some(secs(15)));
        assert_eq!(built.wait, DEFAULT_WAIT);
        assert_eq!(built.backout_queue, None);
        let waits = [
            receiving[0].clone(),
            receiving[1].clone(),
            given("wait", "250ms"),
            given("backout_queue", "ORDERS.BACKOUT"),
        ];
        let waiting = IbmMqTransport::open("mq.example:1414", Applies::Receive, &waits);
        let waiting = waiting.expect("built");
        assert_eq!(waiting.wait, Duration::from_millis(250));
        assert_eq!(waiting.backout_queue.as_deref(), Some("ORDERS.BACKOUT"));
        let Err(refused) = IbmMqTransport::open("mq.example:1414", Applies::Send, &waits[1..2])
        else {
            panic!("a Send Location's queue manager is required");
        };
        assert!(
            refused.message.contains("\"queue_manager\""),
            "{}",
            refused.message
        );
        let Err(refused) = IbmMqTransport::open("mq.example:1414", Applies::Send, &waits[..1])
        else {
            panic!("a Send Location's queue is required");
        };
        assert!(refused.message.contains("\"queue\""), "{}", refused.message);
    }

    #[test]
    fn a_put_is_persistent_unless_the_location_says_not() {
        for persistent in [true, false] {
            let (listener, address) = socket::bind_tcp("127.0.0.1:0").expect("binding");
            let near = std::thread::spawn(move || {
                let mut settings = vec![
                    given("queue_manager", "QM1"),
                    given("queue", "ORDERS"),
                    given("timeout", "2s"),
                ];
                if !persistent {
                    settings.push(("persistent".to_string(), Given::Boolean(false)));
                }
                IbmMqTransport::open(&address, Applies::Send, &settings)?.send("", b"order")
            });
            let mut session = QueueManager::new("QM1")
                .with_queue("ORDERS")
                .accept(&listener, Some(secs(2)))
                .expect("accepting");
            session.next_put().expect("put").expect("one");
            near.join().expect("thread").expect("sent");
            assert_eq!(session.persistent(), [persistent]);
        }
    }

    #[test]
    fn a_send_location_puts_on_its_queue_and_a_target_naming_another_wins() {
        let (listener, address) = socket::bind_tcp("127.0.0.1:0").expect("binding");
        let location = format!("ibm-mq://{address}");
        let near = std::thread::spawn(move || {
            let given = [
                given("queue_manager", "QM1"),
                given("queue", "ORDERS"),
                given("timeout", "2s"),
            ];
            let near = IbmMqTransport::open(&location, Applies::Send, &given)?;
            near.send(IbmMqTransport::own_target(&location), b"own")?;
            near.send("INVOICES", b"other")
        });
        let mut session = QueueManager::new("QM1")
            .with_queue("ORDERS")
            .with_queue("INVOICES")
            .accept(&listener, Some(secs(2)))
            .expect("accepting");
        let own = session.next_put().expect("own").expect("put");
        assert!(
            own.origin_uri.starts_with("ibm-mq://QM1/ORDERS?"),
            "{}",
            own.origin_uri
        );
        let other = session.next_put().expect("other").expect("put");
        assert!(
            other.origin_uri.starts_with("ibm-mq://QM1/INVOICES?"),
            "{}",
            other.origin_uri
        );
        near.join().expect("thread").expect("putting");
        assert_eq!(session.queue("ORDERS"), [b"own".to_vec()]);
        assert_eq!(session.queue("INVOICES"), [b"other".to_vec()]);
    }

    #[cfg(feature = "tls")]
    #[test]
    fn a_location_names_its_cipher_spec_and_one_weak_or_a_channel_mq_cannot_indicate_is_refused() {
        use xcore::settings::Given;
        let open = |more: &[(String, Given)]| {
            let mut given = vec![given("queue_manager", "QM1"), given("queue", "ORDERS")];
            given.extend_from_slice(more);
            IbmMqTransport::open("mq.example:1414", Applies::Send, &given)
        };
        let weak = [given("cipher_spec", "TLS_RSA_WITH_AES_128_GCM_SHA256")];
        let Err(refused) = open(&weak) else {
            panic!("RSA key transport is refused");
        };
        assert!(refused.message.contains("forward secrecy"), "{refused}");
        let lowercase = [
            given("cipher_spec", "ANY_TLS13"),
            given("channel", "xmip.svrconn"),
        ];
        let Err(refused) = open(&lowercase) else {
            panic!("a channel MQ cannot indicate");
        };
        assert!(refused.message.contains("outbound_sni"), "{refused}");
        let by_host = [
            lowercase[0].clone(),
            lowercase[1].clone(),
            given("outbound_sni", "host_name"),
        ];
        let built = open(&by_host).expect("the host indicated");
        assert!(built.protection.is_guarded());
        let clear = open(&[]).expect("in the clear");
        assert!(!clear.protection.is_guarded());
    }
}
