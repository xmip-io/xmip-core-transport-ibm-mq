//! The transmission segment: what every MQ exchange on a socket is cut
//! into.
//!
//! Every message between a client and a queue manager travels as one or
//! more segments, each opening with a transmission segment header — the
//! `TSHM` of a multiplexed conversation: eyecatcher, length, conversation
//! and request ids, byte order, segment type, control flags, the logical
//! unit of work, encoding and CCSID — thirty-six bytes before anything
//! else. An API call follows it with a sixteen-byte API header — reply
//! length, completion code, reason code, object handle — and then the
//! structures the call carries. A message longer than the transmission
//! size the two sides agreed is cut across several segments, the first
//! flagged first and the last flagged last, and the reader here puts it
//! back together before anyone above sees it.

use std::io::{Read, Write};

use net::MAX_BODY;
use net::ceiling;
use transport::error::{Result, TransportError, classify, protocol_error};

/// The transmission segment header's length: `TSHM`.
const TSHM_LENGTH: usize = 36;
/// The API header's length.
const API_LENGTH: usize = 16;
/// The transmission size every segment stays under, as MQ negotiates it.
pub const MAX_TRANSMISSION: usize = 32_766;

/// Segment types, MQ's own values.
pub const INITIAL_DATA: u8 = 0x01;
/// The user identification record, `MQ_TST_CONAUTH_INFO`
/// (`security_parameters.rs`): sent before `MQCONN`, answered by it.
pub const CONNECTION_AUTHENTICATION: u8 = 0x0A;
pub const MQCONN: u8 = 0x81;
pub const MQDISC: u8 = 0x82;
pub const MQOPEN: u8 = 0x83;
pub const MQCLOSE: u8 = 0x84;
pub const MQGET: u8 = 0x85;
pub const MQPUT: u8 = 0x86;
pub const MQCMIT: u8 = 0x8A;
pub const MQBACK: u8 = 0x8B;
/// A reply is its call's type with the reply bit.
pub const REPLY: u8 = 0x10;

const FIRST: u8 = 0x10;
const LAST: u8 = 0x20;
/// Integers, decimals and floats as the network carries them.
pub const ENCODING: u32 = 0x0000_0111;
/// UTF-8.
pub const CCSID: u16 = 1208;

/// One whole segment, as it left or as it was put back together.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Segment {
    pub kind: u8,
    pub conversation: u32,
    pub request: u32,
    pub body: Vec<u8>,
}

impl Segment {
    #[must_use]
    pub fn new(kind: u8, conversation: u32, request: u32, body: Vec<u8>) -> Self {
        Self {
            kind,
            conversation,
            request,
            body,
        }
    }

    /// The reply to this segment, the same conversation and request.
    #[must_use]
    pub fn reply(&self, body: Vec<u8>) -> Self {
        Self::new(self.kind | REPLY, self.conversation, self.request, body)
    }
}

/// The API header an API call opens with.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ApiHeader {
    pub reply_length: u32,
    pub completion: u32,
    pub reason: u32,
    pub handle: u32,
}

impl ApiHeader {
    /// A call on `handle`, nothing wrong yet.
    #[must_use]
    pub const fn call(handle: u32) -> Self {
        Self {
            reply_length: 0,
            completion: 0,
            reason: 0,
            handle,
        }
    }

    /// A failed reply with `reason`.
    #[must_use]
    pub const fn failed(reason: u32, handle: u32) -> Self {
        Self {
            reply_length: 0,
            completion: 2,
            reason,
            handle,
        }
    }

    #[must_use]
    pub fn encode(&self) -> [u8; API_LENGTH] {
        let mut out = [0u8; API_LENGTH];
        out[0..4].copy_from_slice(&self.reply_length.to_be_bytes());
        out[4..8].copy_from_slice(&self.completion.to_be_bytes());
        out[8..12].copy_from_slice(&self.reason.to_be_bytes());
        out[12..16].copy_from_slice(&self.handle.to_be_bytes());
        out
    }

    /// The header at the start of `body`, and what follows it.
    ///
    /// # Errors
    /// Where the body is shorter than a header.
    pub fn decode(body: &[u8]) -> Result<(Self, &[u8])> {
        let (head, rest) = body
            .split_at_checked(API_LENGTH)
            .ok_or_else(|| protocol_error("a segment too short for an API header"))?;
        Ok((
            Self {
                reply_length: be32_at(head, 0)?,
                completion: be32_at(head, 4)?,
                reason: be32_at(head, 8)?,
                handle: be32_at(head, 12)?,
            },
            rest,
        ))
    }
}

/// What one transmission carries of a segment's body after its header.
const ROOM: usize = MAX_TRANSMISSION - TSHM_LENGTH;

/// Write `segment`, cut across as many transmissions as its body needs.
///
/// # Errors
/// Where the connection could not be written.
pub fn write_segment(writer: &mut impl Write, segment: &Segment) -> Result<()> {
    let mut pieces = segment
        .body
        .chunks(ROOM)
        .chain(std::iter::once(&[][..]).take(usize::from(segment.body.is_empty())))
        .enumerate()
        .peekable();
    while let Some((n, piece)) = pieces.next() {
        let mut flags = 0;
        if n == 0 {
            flags |= FIRST;
        }
        if pieces.peek().is_none() {
            flags |= LAST;
        }
        // Under the transmission size, so the length the header carries
        // holds it.
        let (total, length) = TSHM_LENGTH
            .checked_add(piece.len())
            .and_then(|total| Some((total, u32::try_from(total).ok()?)))
            .ok_or_else(|| protocol_error("a segment longer than its header counts"))?;
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(b"TSHM");
        out.extend_from_slice(&length.to_be_bytes());
        out.extend_from_slice(&segment.conversation.to_be_bytes());
        out.extend_from_slice(&segment.request.to_be_bytes());
        out.push(1);
        out.push(segment.kind);
        out.push(flags);
        out.push(0);
        out.extend_from_slice(&[0u8; 8]);
        out.extend_from_slice(&ENCODING.to_be_bytes());
        out.extend_from_slice(&CCSID.to_be_bytes());
        out.extend_from_slice(&[0u8; 2]);
        out.extend_from_slice(piece);
        writer
            .write_all(&out)
            .map_err(|e| classify("writing a segment", &e))?;
    }
    writer
        .flush()
        .map_err(|e| classify("flushing a segment", &e))
}

/// Read one whole segment, putting a cut one back together; `None` where
/// the peer closed between segments.
///
/// # Errors
/// Where the connection broke, the eyecatcher is not `TSHM`, the segment
/// is a big-endian one this reader does not take, or the pieces exceed
/// `net::MAX_BODY`.
pub fn read_segment(reader: &mut impl Read) -> Result<Option<Segment>> {
    let mut whole: Option<Segment> = None;
    loop {
        let Some(head) = net::read::header::<TSHM_LENGTH>(reader, "a segment header")? else {
            if whole.is_none() {
                return Ok(None);
            }
            return Err(protocol_error("a message that ended between its segments"));
        };
        if &head[0..4] != b"TSHM" {
            return Err(protocol_error(format!(
                "not a transmission segment: {:?}",
                String::from_utf8_lossy(&head[0..4])
            )));
        }
        let length = be32_at(&head, 4)? as usize;
        // What follows the header: none where the length says less than the
        // header itself.
        let Some(after) = length
            .checked_sub(TSHM_LENGTH)
            .filter(|_| length <= MAX_TRANSMISSION)
        else {
            return Err(protocol_error(format!("a segment of {length} bytes")));
        };
        if head[16] != 1 {
            return Err(protocol_error(
                "a little-endian segment, which this reader does not take",
            ));
        }
        let mut piece = vec![0u8; after];
        reader
            .read_exact(&mut piece)
            .map_err(|e| classify("reading a segment", &e))?;
        let flags = head[18];
        if let Some(segment) = whole.as_mut() {
            // A ceiling: a sum past usize is past MAX_BODY as well.
            ceiling::within(
                segment.body.len().saturating_add(piece.len()),
                MAX_BODY,
                "Xmip puts together in one message",
            )?;
            segment.body.extend_from_slice(&piece);
        } else {
            // The first piece is the body begun, moved rather than copied.
            let (conversation, request) = (be32_at(&head, 8)?, be32_at(&head, 12)?);
            whole = Some(Segment::new(head[17], conversation, request, piece));
        }
        if flags & LAST != 0 {
            return Ok(whole);
        }
    }
}

/// The big-endian integer of the four bytes at `at`.
///
/// # Errors
/// Where `bytes` ends before them.
pub fn be32_at(bytes: &[u8], at: usize) -> Result<u32> {
    bytes
        .get(at..)
        .and_then(<[u8]>::first_chunk::<4>)
        .map(|word| u32::from_be_bytes(*word))
        .ok_or_else(|| cut_short(at))
}

/// The refusal of a structure that ends before byte `at`.
pub(crate) fn cut_short(at: usize) -> TransportError {
    protocol_error(format!("a structure cut short at byte {at}"))
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;

    #[test]
    fn a_segment_round_trips_and_a_long_one_is_cut_and_put_together() {
        let long: Vec<u8> = (0..100_000u32)
            .map(|n| u8::try_from(n % 253).unwrap_or(0))
            .collect();
        let segment = Segment::new(MQPUT, 3, 7, long);
        let mut wire = Vec::new();
        write_segment(&mut wire, &segment).expect("writing");
        assert_eq!(wire.len(), 100_000 + 4 * TSHM_LENGTH, "four transmissions");
        assert_eq!(&wire[0..4], b"TSHM");
        assert_eq!(wire[18], FIRST, "the first is flagged first");
        let back = read_segment(&mut &wire[..]).expect("reading").expect("one");
        assert_eq!(back, segment);
        let empty = Segment::new(MQDISC, 3, 8, Vec::new());
        let mut wire = Vec::new();
        write_segment(&mut wire, &empty).expect("writing");
        assert_eq!(wire.len(), TSHM_LENGTH);
        assert_eq!(wire[18], FIRST | LAST);
        assert_eq!(read_segment(&mut &wire[..]).expect("reading"), Some(empty));
        assert_eq!(read_segment(&mut &b""[..]).expect("closed"), None);
    }

    #[test]
    fn an_api_header_encodes_and_a_wrong_eyecatcher_is_refused() {
        let header = ApiHeader::failed(2085, 2);
        let mut body = header.encode().to_vec();
        body.extend_from_slice(b"rest");
        let (back, rest) = ApiHeader::decode(&body).expect("decoding");
        assert_eq!(back, header);
        assert_eq!(rest, b"rest");
        assert_matches!(ApiHeader::decode(b"short"), Err(_));
        let header = b"TSH \0\0\0\x24............................";
        let error = read_segment(&mut &header[..]).expect_err("TSH");
        assert!(!error.retryable);
    }
}
