//! This technology's declaration: the transport guide's "The declaration",
//! `module/core/capability/transport/doc/adding-a-transport.md`. The channel
//! and the wait a Location takes unless told otherwise are declared here, and
//! the code takes them from here.

use std::time::Duration;

use xcore::settings::{Applies, Fixed, Kind, Presence, Setting, Settings};

/// The channel a client connects on unless told otherwise.
pub const DEFAULT_CHANNEL: &str = "SYSTEM.DEF.SVRCONN";

/// How long a receive's get waits on an empty queue when the Location
/// does not say (`wait`): a message put meanwhile is got at once, so the
/// wait adds nothing to a message's latency, and a Location stopping is
/// heard within it.
pub const DEFAULT_WAIT: Duration = Duration::from_secs(1);

/// The `CipherSpec` a Location's channel names: TLS from the first byte
/// (`protection.rs`).
pub const CIPHER_SPEC: Setting = Setting {
    name: "cipher_spec",
    kind: Kind::Text,
    presence: Presence::Optional,
    meaning: "The CipherSpec the server-connection channel names (SSLCIPH), as IBM MQ names \
              it — TLS_AES_256_GCM_SHA384, ECDHE_RSA_AES_128_GCM_SHA256, ANY_TLS13: the \
              connection speaks TLS from its first byte, offering the suites it means alone. \
              One without forward secrecy or an AEAD is refused, saying what to name instead. \
              In the clear when left out.",
    applies: Applies::Both,
};

/// The name indicated in TLS is the channel's, as IBM MQ writes it: what
/// `outbound_sni` is unless told otherwise.
pub const SNI_CHANNEL: &str = "channel";

/// The name indicated in TLS is the host's.
pub const SNI_HOST_NAME: &str = "host_name";

/// Which name a guarded connection indicates in TLS (SNI), as IBM MQ's
/// `OutboundSNI` says.
pub const OUTBOUND_SNI: Setting = Setting {
    name: "outbound_sni",
    kind: Kind::Choice {
        choices: &[SNI_CHANNEL, SNI_HOST_NAME],
    },
    presence: Presence::Default(Fixed::Text(SNI_CHANNEL)),
    meaning: "The name a connection guarded by a CipherSpec indicates in TLS (SNI): channel, \
              the channel's as IBM MQ writes it, to2e-qmgr1.chl.mq.ibm.com for TO.QMGR1, so a \
              queue manager presents the certificate its channel names (CERTLABL); host_name, \
              the host's, for a queue manager behind something that routes by host name. \
              IBM MQ's OutboundSNI.",
    applies: Applies::Both,
};

/// Where a Receive Location puts a message Xmip refused.
pub const BACKOUT_QUEUE: Setting = Setting {
    name: "backout_queue",
    kind: Kind::Text,
    presence: Presence::Optional,
    meaning: "The queue a message Xmip refused is put on, in the unit of work that takes it \
              off its own: the backout requeue queue the queue names (BOQNAME). It keeps the \
              descriptor it was put with. Taken off the queue and kept nowhere in IBM MQ when \
              left out.",
    applies: Applies::Receive,
};

/// The user the Location's own secret is the password of.
pub const USER: Setting = Setting {
    name: "user",
    kind: Kind::Text,
    presence: Presence::Optional,
    meaning: "The user the user identification record (MQCSP) presents, its password the \
              secret the Location names; a Party's identity names its own. Presented inside \
              the channel's TLS alone.",
    applies: Applies::Both,
};

/// Every setting a Location takes beyond its address, the queue manager's
/// listener, host and port: where a Location connects.
pub const SETTINGS: &Settings = &Settings {
    technology: env!("CARGO_PKG_NAME"),
    settings: &[
        Setting {
            name: "queue_manager",
            kind: Kind::Text,
            presence: Presence::Required,
            meaning: "The queue manager a Location connects to unless the target names \
                      another.",
            applies: Applies::Both,
        },
        Setting {
            name: "queue",
            kind: Kind::Text,
            presence: Presence::Required,
            meaning: "The queue a Receive Location gets every waiting message from, or a \
                      Send Location puts on.",
            applies: Applies::Both,
        },
        Setting {
            name: "channel",
            kind: Kind::Text,
            presence: Presence::Default(Fixed::Text(DEFAULT_CHANNEL)),
            meaning: "The server-connection channel a Location connects on.",
            applies: Applies::Both,
        },
        transport::configured::timeout(
            Applies::Both,
            None,
            "How long a queue manager that stops mid-reply is waited on; \
             unbounded when left out.",
        ),
        Setting {
            name: "wait",
            kind: Kind::Duration,
            presence: Presence::Default(Fixed::Duration(DEFAULT_WAIT)),
            meaning: "How long a receive waits on an empty queue for a message to be put \
                      (MQGMO_WAIT); zero answers at once.",
            applies: Applies::Receive,
        },
        transport::PERSISTENT,
        BACKOUT_QUEUE,
        CIPHER_SPEC,
        transport::TLS_NAME,
        OUTBOUND_SNI,
        USER,
    ],
};

/// This technology's schemes, as [`transport::Configured::SCHEMES`] defines
/// them.
pub const SCHEMES: &[&str] = &["ibm-mq", "mq"];
