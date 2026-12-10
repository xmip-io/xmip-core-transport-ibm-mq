//! The name a Location indicates in its TLS handshake (SNI, RFC 6066
//! section 3), as IBM MQ indicates it: the channel's, so a queue manager
//! that presents a certificate per channel (`CERTLABL`) presents the
//! channel's own.
//!
//! IBM MQ writes a channel name as a host name (*How IBM MQ provides
//! multiple certificates capability*, IBM MQ 9.4): an uppercase letter
//! folded to lowercase, a digit as it is, and every other character — a
//! lowercase letter, `.`, `_`, `/`, `%` — as its two hexadecimal digits,
//! lowercase, and a hyphen; then `.chl.mq.ibm.com`. `TO.QMGR1` is
//! `to2e-qmgr1.chl.mq.ibm.com`. A channel ending in a character written
//! as hexadecimal ends its label in a hyphen, which no host name does, so
//! it is refused in words as the Location is built, as IBM MQ refuses it.
//! Where the queue manager stands behind something that routes by host
//! name, `outbound_sni = "host_name"` indicates the host instead, IBM MQ's
//! `OutboundSNI=HOSTNAME`.

use transport::error::{Result, TransportError};

use crate::declaration::{OUTBOUND_SNI, SNI_HOST_NAME};

/// What follows a channel's name: IBM MQ's own domain for channels.
const CHANNELS: &str = ".chl.mq.ibm.com";

/// The name IBM MQ indicates for `channel`.
///
/// # Errors
///
/// Permanent, in words: an empty channel, or one whose name would end its
/// label in a hyphen.
pub(crate) fn of_channel(channel: &str) -> Result<String> {
    let mut written = String::new();
    for character in channel.chars() {
        match character {
            'A'..='Z' => written.push(character.to_ascii_lowercase()),
            '0'..='9' => written.push(character),
            other => {
                let mut bytes = [0u8; 4];
                for byte in other.encode_utf8(&mut bytes).bytes() {
                    // Two lowercase hexadecimal digits, written in place.
                    written.extend(char::from_digit(u32::from(byte / 16), 16));
                    written.extend(char::from_digit(u32::from(byte % 16), 16));
                    written.push('-');
                }
            }
        }
    }
    if written.is_empty() || written.ends_with('-') {
        return Err(TransportError::permanent(format!(
            "IBM MQ indicates the channel {channel:?} in TLS as \"{written}{CHANNELS}\", which \
             is no host name: a channel a CipherSpec guards ends in an uppercase letter or a \
             digit, or the Location says {} = \"{SNI_HOST_NAME}\"",
            OUTBOUND_SNI.name
        )));
    }
    written.push_str(CHANNELS);
    Ok(written)
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;

    #[test]
    fn a_channel_is_indicated_as_ibm_mq_writes_it() {
        assert_eq!(
            of_channel("TO.QMGR1").expect("IBM's example"),
            "to2e-qmgr1.chl.mq.ibm.com"
        );
        assert_eq!(
            of_channel("to.qmgr1").expect("IBM's lowercase example"),
            "74-6f-2e-71-6d-67-72-1.chl.mq.ibm.com"
        );
        assert_eq!(
            of_channel("SYSTEM.DEF.SVRCONN").expect("the default channel"),
            "system2e-def2e-svrconn.chl.mq.ibm.com"
        );
        assert_eq!(
            of_channel("XMIP_1/A%2").expect("every character IBM MQ allows"),
            "xmip5f-12f-a25-2.chl.mq.ibm.com"
        );
    }

    #[test]
    fn a_channel_ending_its_label_in_a_hyphen_is_refused_saying_how_to_go_on() {
        let refused = of_channel("XMIP.svrconn").expect_err("ends in a lowercase letter");
        assert!(!refused.retryable);
        assert!(refused.message.contains("no host name"), "{refused}");
        assert!(refused.message.contains("host_name"), "{refused}");
        assert_matches!(of_channel(""), Err(_), "no channel");
    }
}
