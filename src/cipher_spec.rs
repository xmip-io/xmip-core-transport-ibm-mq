//! The `CipherSpec` a server-connection channel names (`SSLCIPH`), read into
//! the TLS suites it means, by their IANA names, which Xmip's TLS offers
//! alone (`tls::Suites`).
//!
//! IBM MQ names its `CipherSpec`s its own way (*Enabling `CipherSpec`s*, IBM
//! MQ 9.4): the TLS 1.3 ones as IANA does, `TLS_AES_128_GCM_SHA256`; the
//! TLS 1.2 ones shorter, `ECDHE_RSA_AES_128_GCM_SHA256`; and five aliases,
//! `ANY` and `ANY_TLS12_OR_HIGHER` every suite of TLS 1.2 and 1.3,
//! `ANY_TLS12` those of TLS 1.2, `ANY_TLS13` and `ANY_TLS13_OR_HIGHER` those
//! of TLS 1.3. Every `CipherSpec` spoken is an AEAD with an ephemeral key
//! exchange. A `CipherSpec` IBM MQ names that is weak — RSA key transport,
//! CBC, a tag of eight bytes, a null cipher, RC4, RC2, DES, 3DES, an export
//! grade, SSL 3.0 — is refused in words saying why and what to name
//! instead, as is AES in CCM, which Xmip's TLS does not speak; a name IBM
//! MQ does not give is refused as one.

use transport::error::{Result, TransportError};

/// The suites of TLS 1.3 Xmip speaks, by their IANA names.
const TLS13: &[&str] = &[
    "TLS_AES_256_GCM_SHA384",
    "TLS_AES_128_GCM_SHA256",
    "TLS_CHACHA20_POLY1305_SHA256",
];

/// The suites of TLS 1.2 Xmip speaks, by their IANA names.
const TLS12: &[&str] = &[
    "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
];

/// Every suite Xmip speaks, TLS 1.3's first.
const EVERY: &[&str] = &[
    "TLS_AES_256_GCM_SHA384",
    "TLS_AES_128_GCM_SHA256",
    "TLS_CHACHA20_POLY1305_SHA256",
    "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
];

/// Each `CipherSpec` spoken, by IBM MQ's name, and the suites it means.
const SPOKEN: &[(&str, &[&str])] = &[
    ("TLS_AES_128_GCM_SHA256", &["TLS_AES_128_GCM_SHA256"]),
    ("TLS_AES_256_GCM_SHA384", &["TLS_AES_256_GCM_SHA384"]),
    (
        "TLS_CHACHA20_POLY1305_SHA256",
        &["TLS_CHACHA20_POLY1305_SHA256"],
    ),
    (
        "ECDHE_ECDSA_AES_128_GCM_SHA256",
        &["TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"],
    ),
    (
        "ECDHE_ECDSA_AES_256_GCM_SHA384",
        &["TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"],
    ),
    (
        "ECDHE_ECDSA_CHACHA20_POLY1305",
        &["TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"],
    ),
    (
        "ECDHE_RSA_AES_128_GCM_SHA256",
        &["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"],
    ),
    (
        "ECDHE_RSA_AES_256_GCM_SHA384",
        &["TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"],
    ),
    (
        "ECDHE_RSA_CHACHA20_POLY1305",
        &["TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"],
    ),
    ("ANY", EVERY),
    ("ANY_TLS12", TLS12),
    ("ANY_TLS12_OR_HIGHER", EVERY),
    ("ANY_TLS13", TLS13),
    ("ANY_TLS13_OR_HIGHER", TLS13),
];

/// The `CipherSpec`s IBM MQ names that Xmip refuses, and why.
const REFUSED: &[(&[&str], &str)] = &[
    (
        &[
            "TLS_RSA_WITH_AES_128_CBC_SHA256",
            "TLS_RSA_WITH_AES_256_CBC_SHA256",
            "TLS_RSA_WITH_AES_128_GCM_SHA256",
            "TLS_RSA_WITH_AES_256_GCM_SHA384",
        ],
        "keys by RSA key transport, without forward secrecy: the queue manager's key, \
         found later, reads every session recorded; IBM MQ deprecates it and disables it \
         by default from 9.4.1. Name ECDHE_RSA_AES_128_GCM_SHA256 or a TLS 1.3 CipherSpec",
    ),
    (
        &[
            "ECDHE_ECDSA_AES_128_CBC_SHA256",
            "ECDHE_ECDSA_AES_256_CBC_SHA384",
            "ECDHE_RSA_AES_128_CBC_SHA256",
            "ECDHE_RSA_AES_256_CBC_SHA384",
        ],
        "is CBC with its integrity code under the cipher, open to padding oracles (Lucky \
         Thirteen); Xmip's TLS speaks AEAD suites alone. Name the GCM CipherSpec of the same \
         key exchange, as ECDHE_RSA_AES_128_GCM_SHA256",
    ),
    (
        &["TLS_AES_128_CCM_8_SHA256", "ECDHE_ECDSA_AES128_CCM8"],
        "carries an integrity tag of eight bytes, which RFC 8446 marks not recommended. \
         Name TLS_AES_128_GCM_SHA256",
    ),
    (
        &["TLS_AES_128_CCM_SHA256"],
        "is AES in CCM, which Xmip's TLS does not speak. Name TLS_AES_128_GCM_SHA256, the \
         same cipher in GCM",
    ),
    (
        &[
            "NULL_MD5",
            "NULL_SHA",
            "TLS_RSA_WITH_NULL_MD5",
            "TLS_RSA_WITH_NULL_SHA",
            "TLS_RSA_WITH_NULL_SHA256",
            "TLS_RSA_WITH_NULL_NULL",
            "ECDHE_ECDSA_NULL_SHA256",
            "ECDHE_RSA_NULL_SHA256",
        ],
        "encrypts nothing. Name a TLS 1.3 CipherSpec",
    ),
    (
        &[
            "RC4_MD5_US",
            "RC4_SHA_US",
            "RC4_MD5_EXPORT",
            "RC4_56_SHA_EXPORT1024",
            "RC2_MD5_EXPORT",
            "TLS_RSA_EXPORT_WITH_RC4_40_MD5",
            "TLS_RSA_EXPORT_WITH_RC2_40_MD5",
            "TLS_RSA_WITH_RC4_128_MD5",
            "TLS_RSA_WITH_RC4_128_SHA",
            "TLS_RSA_WITH_RC4_128_SHA256",
            "ECDHE_ECDSA_RC4_128_SHA256",
            "ECDHE_RSA_RC4_128_SHA256",
        ],
        "is RC4 or RC2, both broken, and IBM MQ removed it. Name a TLS 1.3 CipherSpec",
    ),
    (
        &[
            "DES_SHA_EXPORT",
            "DES_SHA_EXPORT1024",
            "FIPS_WITH_DES_CBC_SHA",
            "FIPS_WITH_3DES_EDE_CBC_SHA",
            "TRIPLE_DES_SHA_US",
            "TLS_RSA_WITH_DES_CBC_SHA",
            "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
            "ECDHE_ECDSA_3DES_EDE_CBC_SHA256",
            "ECDHE_RSA_3DES_EDE_CBC_SHA256",
        ],
        "is DES or 3DES, whose 64-bit blocks repeat within a long session (Sweet32), and \
         IBM MQ removed it. Name a TLS 1.3 CipherSpec",
    ),
    (
        &[
            "AES_SHA_US",
            "TLS_RSA_WITH_AES_128_CBC_SHA",
            "TLS_RSA_WITH_AES_256_CBC_SHA",
        ],
        "is SSL 3.0 or TLS 1.0, which RFC 7568 and RFC 8996 retire, and IBM MQ removed it. \
         Name a TLS 1.3 CipherSpec",
    ),
];

/// A `CipherSpec` a Location names, and the suites it means.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CipherSpec {
    name: &'static str,
    suites: &'static [&'static str],
}

impl CipherSpec {
    /// The `CipherSpec` `name`, as IBM MQ names it.
    ///
    /// # Errors
    ///
    /// Permanent, in words: a `CipherSpec` Xmip refuses, saying why and what
    /// to name; a name IBM MQ does not give, naming those spoken.
    pub fn named(name: &str) -> Result<Self> {
        if let Some((name, suites)) = SPOKEN.iter().find(|(spoken, _)| *spoken == name) {
            return Ok(Self { name, suites });
        }
        if let Some((_, why)) = REFUSED.iter().find(|(names, _)| names.contains(&name)) {
            return Err(TransportError::permanent(format!(
                "the CipherSpec {name} {why}"
            )));
        }
        let spoken: Vec<&str> = SPOKEN.iter().map(|(spoken, _)| *spoken).collect();
        Err(TransportError::permanent(format!(
            "{name:?} is no CipherSpec IBM MQ names; Xmip speaks {}",
            spoken.join(", ")
        )))
    }

    /// Its name, as IBM MQ gives it.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        self.name
    }

    /// The suites it means, by their IANA names, as Xmip's TLS offers them.
    #[must_use]
    pub const fn suites(&self) -> &'static [&'static str] {
        self.suites
    }

    /// The suites it means, as Xmip's TLS narrows a connection to them.
    ///
    /// # Errors
    ///
    /// None for a `CipherSpec` read here: every suite one means is spoken.
    #[cfg(feature = "tls")]
    pub fn offered(&self) -> Result<tls::Suites> {
        Ok(tls::Suites::named(self.suites)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "tls")]
    #[test]
    fn every_cipher_spec_spoken_means_suites_xmips_tls_speaks() {
        for (name, suites) in SPOKEN {
            let spec = CipherSpec::named(name).expect("spoken");
            assert_eq!(spec.suites(), *suites);
            let offered = spec.offered().expect("every suite spoken");
            assert_eq!(offered.names().len(), suites.len(), "{name}");
        }
        assert_eq!(EVERY.len(), TLS13.len() + TLS12.len());
        assert!(
            EVERY
                .iter()
                .all(|suite| tls::suite::spoken().contains(suite))
        );
        let tls13 = CipherSpec::named("ANY_TLS13").expect("an alias");
        assert!(tls13.suites().iter().all(|suite| !suite.contains("ECDHE")));
    }

    #[test]
    fn a_weak_cipher_spec_is_refused_saying_why_and_an_unknown_one_as_none() {
        let rsa = CipherSpec::named("TLS_RSA_WITH_AES_256_GCM_SHA384").expect_err("weak");
        assert!(!rsa.retryable);
        assert!(rsa.message.contains("without forward secrecy"), "{rsa}");
        assert!(
            rsa.message.contains("ECDHE_RSA_AES_128_GCM_SHA256"),
            "{rsa}"
        );
        let cbc = CipherSpec::named("ECDHE_RSA_AES_128_CBC_SHA256").expect_err("CBC");
        assert!(cbc.message.contains("padding oracles"), "{cbc}");
        let ccm = CipherSpec::named("TLS_AES_128_CCM_SHA256").expect_err("CCM");
        assert!(ccm.message.contains("does not speak"), "{ccm}");
        let rc4 = CipherSpec::named("TLS_RSA_WITH_RC4_128_SHA").expect_err("RC4");
        assert!(rc4.message.contains("RC4"), "{rc4}");
        let unknown = CipherSpec::named("tls_aes_128_gcm_sha256").expect_err("its case");
        assert!(
            unknown.message.contains("no CipherSpec IBM MQ names"),
            "{unknown}"
        );
        assert!(unknown.message.contains("ANY_TLS13"), "{unknown}");
        let names: Vec<&str> = REFUSED
            .iter()
            .flat_map(|(names, _)| names.iter().copied())
            .collect();
        assert!(
            names
                .iter()
                .all(|name| SPOKEN.iter().all(|(spoken, _)| spoken != name)),
            "none spoken and refused at once"
        );
    }
}
