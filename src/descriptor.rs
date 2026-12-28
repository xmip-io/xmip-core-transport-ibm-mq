//! The structures an MQ call carries: the message descriptor, the put and
//! get options, the object descriptor, and the initial data two sides
//! open with.
//!
//! Each is MQ's own version-1 layout to the byte — `MQMD` is 324 bytes,
//! `MQPMO` 128, `MQGMO` 72, `MQOD` 168 — with text fields space-padded to
//! their width as the C headers declare them. What Xmip reads of each is
//! little: a name, a handle's options, a message id, a length. The rest is
//! carried so a queue manager sees what it expects.

use std::iter;

use transport::error::{Result, protocol_error};

use crate::segment::{be32_at, cut_short};

pub const MQMD_LENGTH: usize = 324;
pub const MQPMO_LENGTH: usize = 128;
pub const MQGMO_LENGTH: usize = 72;
const MQOD_LENGTH: usize = 168;
const ID_LENGTH: usize = 96;

/// `MQOO_INPUT_AS_Q_DEF`.
pub const OPEN_INPUT: u32 = 0x0000_0001;
/// `MQOO_OUTPUT`.
pub const OPEN_OUTPUT: u32 = 0x0000_0010;
/// `MQOO_FAIL_IF_QUIESCING`.
pub const OPEN_FAIL_IF_QUIESCING: u32 = 0x0000_2000;
/// `MQGMO_SYNCPOINT`: the get is part of the connection's unit of work,
/// and the message leaves the queue only when it is committed.
pub const GET_SYNCPOINT: u32 = 0x0000_0002;
/// `MQGMO_FAIL_IF_QUIESCING`.
pub const GET_FAIL_IF_QUIESCING: u32 = 0x0000_2000;
/// `MQGMO_WAIT`: an empty queue is waited on for the get options' wait
/// interval, and a message put meanwhile is got at once; `2033` comes only
/// once the interval is over.
pub const GET_WAIT: u32 = 0x0000_0001;
/// `MQPMO_SYNCPOINT`: the put is part of the connection's unit of work, and
/// the message is on its queue only when it is committed.
pub const PUT_SYNCPOINT: u32 = 0x0000_0002;
/// `MQPMO_FAIL_IF_QUIESCING`.
pub const PUT_FAIL_IF_QUIESCING: u32 = 0x0000_2000;
/// `MQPER_PERSISTENT`: the queue manager logs the message before it answers
/// the put, and a restart keeps it.
const PERSISTENT: u32 = 1;
/// `MQPER_NOT_PERSISTENT`: a restart loses it.
const NOT_PERSISTENT: u32 = 0;
/// `MQMT_DATAGRAM`.
const DATAGRAM: u32 = 8;
/// The level of the format and protocol this crate speaks.
const FAP_LEVEL: u8 = 10;

/// `text` in a field `width` wide, space-padded or cut: bytes to extend a
/// structure with, never a buffer of their own.
pub fn fixed(text: &str, width: usize) -> impl Iterator<Item = u8> {
    text.bytes().chain(iter::repeat(b' ')).take(width)
}

/// The text of a fixed field, its padding and any NUL gone.
#[must_use]
pub fn text_of(field: &[u8]) -> String {
    String::from_utf8_lossy(field)
        .trim_end_matches([' ', '\0'])
        .to_string()
}

/// A field of `width` at `at`, or the refusal.
fn field(bytes: &[u8], at: usize, width: usize) -> Result<&[u8]> {
    bytes
        .get(at..)
        .and_then(|from| from.get(..width))
        .ok_or_else(|| cut_short(at))
}

/// The id of twenty-four bytes at `at`, or the refusal.
fn id_at(bytes: &[u8], at: usize) -> Result<[u8; 24]> {
    bytes
        .get(at..)
        .and_then(<[u8]>::first_chunk::<24>)
        .copied()
        .ok_or_else(|| cut_short(at))
}

/// The structure of `length` bytes at the start of `bytes` that opens with
/// `expected`, and what follows it.
fn eyecatcher(bytes: &[u8], expected: [u8; 4], length: usize) -> Result<(&[u8], &[u8])> {
    bytes
        .split_at_checked(length)
        .filter(|(structure, _)| structure.starts_with(&expected))
        .ok_or_else(|| {
            protocol_error(format!(
                "not {:?}: {:?}",
                String::from_utf8_lossy(&expected),
                String::from_utf8_lossy(bytes.get(..4).unwrap_or(bytes))
            ))
        })
}

/// The `MsgId` a keyed put carries: a UUID's sixteen octets, then eight
/// zeros; any other key's UTF-8 octets, cut or zero-padded to twenty-four.
/// The same key is the same id, which a consumer recognizes a repeated put
/// by, and which JMS reads as `JMSMessageID`, `ID:` and its hex.
#[must_use]
pub fn message_id_of(key: &str) -> [u8; 24] {
    let mut id = [0u8; 24];
    let digits: String = key.chars().filter(|c| *c != '-').collect();
    let uuid = codec::hex::decode(&digits)
        .ok()
        .filter(|octets| octets.len() == 16 && key.len() == 36);
    let octets = uuid.as_deref().unwrap_or(key.as_bytes());
    for (slot, octet) in id.iter_mut().zip(octets) {
        *slot = *octet;
    }
    id
}

/// The message descriptor, `MQMD` version 1.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MessageDescriptor {
    /// `Persistence`: `MQPER_PERSISTENT` where true, `MQPER_NOT_PERSISTENT`
    /// where not, never the queue's own default.
    pub persistent: bool,
    pub message_id: [u8; 24],
    pub correlation_id: [u8; 24],
    pub format: String,
    /// `UserIdentifier`: who put the message, as the queue manager
    /// recorded it, blank where it recorded no one.
    pub user_identifier: String,
    pub put_application: String,
}

impl MessageDescriptor {
    /// A persistent datagram with no id yet, the queue manager assigns one.
    #[must_use]
    pub fn datagram(put_application: &str) -> Self {
        Self {
            persistent: true,
            message_id: [0; 24],
            correlation_id: [0; 24],
            format: String::new(),
            user_identifier: String::new(),
            put_application: put_application.to_string(),
        }
    }

    /// This descriptor, with `key` as its message id ([`message_id_of`])
    /// where there is one; without, the queue manager assigns one.
    #[must_use]
    pub fn keyed(self, key: Option<&str>) -> Self {
        match key {
            Some(key) => Self {
                message_id: message_id_of(key),
                ..self
            },
            None => self,
        }
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(MQMD_LENGTH);
        out.extend_from_slice(b"MD  ");
        out.extend_from_slice(&1u32.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&DATAGRAM.to_be_bytes());
        out.extend_from_slice(&u32::MAX.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&crate::segment::ENCODING.to_be_bytes());
        out.extend_from_slice(&u32::from(crate::segment::CCSID).to_be_bytes());
        out.extend(fixed(&self.format, 8));
        out.extend_from_slice(&u32::MAX.to_be_bytes());
        let persistence = if self.persistent {
            PERSISTENT
        } else {
            NOT_PERSISTENT
        };
        out.extend_from_slice(&persistence.to_be_bytes());
        out.extend_from_slice(&self.message_id);
        out.extend_from_slice(&self.correlation_id);
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend(fixed("", 48));
        out.extend(fixed("", 48));
        out.extend(fixed(&self.user_identifier, 12));
        out.extend_from_slice(&[0u8; 32]);
        out.extend(fixed("", 32));
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend(fixed(&self.put_application, 28));
        out.extend(fixed("", 8));
        out.extend(fixed("", 8));
        out.extend(fixed("", 4));
        debug_assert_eq!(out.len(), MQMD_LENGTH);
        out
    }

    /// The descriptor at the start of `bytes`, and what follows it.
    ///
    /// # Errors
    /// Where the bytes are not an `MQMD`.
    pub fn decode(bytes: &[u8]) -> Result<(Self, &[u8])> {
        let (md, rest) = eyecatcher(bytes, *b"MD  ", MQMD_LENGTH)?;
        Ok((
            Self {
                persistent: be32_at(md, 44)? == PERSISTENT,
                message_id: id_at(md, 48)?,
                correlation_id: id_at(md, 72)?,
                format: text_of(field(md, 32, 8)?),
                user_identifier: text_of(field(md, 196, 12)?),
                put_application: text_of(field(md, 276, 28)?),
            },
            rest,
        ))
    }
}

/// The put message options, `MQPMO` version 1, with `options`, and the data
/// length that follows them on the wire.
#[must_use]
pub fn encode_put_options(resolved_queue: &str, options: u32, data_length: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(MQPMO_LENGTH + 4);
    out.extend_from_slice(b"PMO ");
    out.extend_from_slice(&1u32.to_be_bytes());
    out.extend_from_slice(&options.to_be_bytes());
    for _ in 0..5 {
        out.extend_from_slice(&0u32.to_be_bytes());
    }
    out.extend(fixed(resolved_queue, 48));
    out.extend(fixed("", 48));
    out.extend_from_slice(&data_length.to_be_bytes());
    out
}

/// The get message options, `MQGMO` version 1, with `options` and the
/// wait interval in milliseconds `wait` (read only under [`GET_WAIT`]), and
/// the buffer length that follows them on the wire.
#[must_use]
pub fn encode_get_options(
    resolved_queue: &str,
    options: u32,
    wait: u32,
    buffer_length: u32,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(MQGMO_LENGTH + 4);
    out.extend_from_slice(b"GMO ");
    out.extend_from_slice(&1u32.to_be_bytes());
    out.extend_from_slice(&options.to_be_bytes());
    out.extend_from_slice(&wait.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend(fixed(resolved_queue, 48));
    out.extend_from_slice(&buffer_length.to_be_bytes());
    out
}

/// Past the put or get options at the start of `bytes`: the length after
/// them, and what follows.
///
/// # Errors
/// Where the bytes are not the options named by `eyecatcher`.
pub fn decode_options(bytes: &[u8], catcher: [u8; 4], length: usize) -> Result<(usize, &[u8])> {
    let (_, rest) = eyecatcher(bytes, catcher, length)?;
    let declared = be32_at(bytes, length)? as usize;
    // The four bytes are there: the length was just read from them.
    Ok((declared, rest.get(4..).unwrap_or_default()))
}

/// The options of the put message options at the start of `bytes`.
///
/// # Errors
/// Where the bytes are not put message options.
pub fn put_options_of(bytes: &[u8]) -> Result<u32> {
    be32_at(eyecatcher(bytes, *b"PMO ", MQPMO_LENGTH)?.0, 8)
}

/// The options and the wait interval in milliseconds of the get message
/// options at the start of `bytes`.
///
/// # Errors
/// Where the bytes are not get message options.
pub fn get_options_of(bytes: &[u8]) -> Result<(u32, u32)> {
    let (gmo, _) = eyecatcher(bytes, *b"GMO ", MQGMO_LENGTH)?;
    Ok((be32_at(gmo, 8)?, be32_at(gmo, 12)?))
}

/// The object descriptor, `MQOD` version 1: a queue by name.
#[must_use]
pub fn encode_object(queue: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(MQOD_LENGTH);
    out.extend_from_slice(b"OD  ");
    out.extend_from_slice(&1u32.to_be_bytes());
    out.extend_from_slice(&1u32.to_be_bytes());
    out.extend(fixed(queue, 48));
    out.extend(fixed("", 48));
    out.extend(fixed("", 48));
    out.extend(fixed("", 12));
    out
}

/// The queue an object descriptor names, and what follows it.
///
/// # Errors
/// Where the bytes are not an `MQOD` naming a queue.
pub fn decode_object(bytes: &[u8]) -> Result<(String, &[u8])> {
    let (od, rest) = eyecatcher(bytes, *b"OD  ", MQOD_LENGTH)?;
    if be32_at(od, 8)? != 1 {
        return Err(protocol_error("an object that is not a queue"));
    }
    Ok((text_of(field(od, 12, 48)?), rest))
}

/// The initial data each side opens with: level, sizes, channel and
/// queue manager.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InitialData {
    pub max_message: u32,
    pub channel: String,
    pub queue_manager: String,
}

impl InitialData {
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(ID_LENGTH);
        out.extend_from_slice(b"ID  ");
        out.push(FAP_LEVEL);
        out.extend_from_slice(&[0, 0, 0, 0]);
        out.extend_from_slice(&50u16.to_be_bytes());
        out.extend_from_slice(
            &u32::try_from(crate::segment::MAX_TRANSMISSION)
                .unwrap_or(0)
                .to_be_bytes(),
        );
        out.extend_from_slice(&self.max_message.to_be_bytes());
        out.extend_from_slice(&999_999_999u32.to_be_bytes());
        out.extend(fixed(&self.channel, 20));
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&crate::segment::CCSID.to_be_bytes());
        out.extend(fixed(&self.queue_manager, 48));
        out.push(0);
        debug_assert_eq!(out.len(), ID_LENGTH);
        out
    }

    /// # Errors
    /// Where the bytes are not initial data.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let (id, _) = eyecatcher(bytes, *b"ID  ", ID_LENGTH)?;
        Ok(Self {
            max_message: be32_at(id, 15)?,
            channel: text_of(field(id, 23, 20)?),
            queue_manager: text_of(field(id, 47, 48)?),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;

    #[test]
    fn every_structure_is_its_declared_length_and_reads_back() {
        let mut md = MessageDescriptor::datagram("xmip");
        md.message_id[0] = 0x41;
        md.persistent = false;
        md.format = "MQSTR".to_string();
        md.user_identifier = "c1".to_string();
        let encoded = md.encode();
        assert_eq!(encoded.len(), MQMD_LENGTH);
        let trailing = [encoded, b"x".to_vec()].concat();
        let (back, rest) = MessageDescriptor::decode(&trailing).expect("md");
        assert_eq!(back, md);
        assert_eq!(rest, b"x");
        let pmo = encode_put_options("ORDERS", PUT_SYNCPOINT, 5);
        assert_eq!(put_options_of(&pmo).expect("options"), PUT_SYNCPOINT);
        assert_eq!(pmo.len(), MQPMO_LENGTH + 4);
        assert_eq!(
            decode_options(&pmo, *b"PMO ", MQPMO_LENGTH).expect("pmo").0,
            5
        );
        let gmo = encode_get_options("", GET_SYNCPOINT | GET_WAIT, 1500, 4096);
        assert_eq!(gmo.len(), MQGMO_LENGTH + 4);
        assert_eq!(get_options_of(&gmo).expect("options"), (0x0003, 1500));
        assert_eq!(
            decode_options(&gmo, *b"GMO ", MQGMO_LENGTH).expect("gmo").0,
            4096
        );
        let od = encode_object("ORDERS");
        assert_eq!(od.len(), MQOD_LENGTH);
        assert_eq!(decode_object(&od).expect("od").0, "ORDERS");
        let id = InitialData {
            max_message: 4_194_304,
            channel: "SYSTEM.DEF.SVRCONN".to_string(),
            queue_manager: "QM1".to_string(),
        };
        assert_eq!(id.encode().len(), ID_LENGTH);
        assert_eq!(InitialData::decode(&id.encode()).expect("id"), id);
    }

    #[test]
    fn a_wrong_eyecatcher_or_a_short_structure_is_refused() {
        assert_matches!(MessageDescriptor::decode(&encode_object("Q")), Err(_));
        assert_matches!(
            decode_object(&[b"OD  ".to_vec(), vec![0; 10]].concat()),
            Err(_)
        );
        assert_matches!(InitialData::decode(b"ID  "), Err(_));
        assert_eq!(text_of(b"ORDERS  \0"), "ORDERS");
        assert_eq!(fixed("Q", 3).collect::<Vec<_>>(), b"Q  ");
    }
}
