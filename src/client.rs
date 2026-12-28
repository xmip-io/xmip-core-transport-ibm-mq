//! Xmip's side of one conversation with a queue manager: connect, open,
//! put, get under syncpoint, commit, back out, close, disconnect.
//!
//! Each call is one segment out and one reply back on the same
//! conversation, the request id counting up. The initial data exchange
//! settles the largest message the two sides will carry, and a put over
//! that is refused here with MQ's own reason, `MQRC_MSG_TOO_BIG_FOR_Q_MGR`,
//! before a byte of it is written. A conversation travels on the socket or
//! in TLS over it (`wire.rs`), and a user and password, where presented,
//! go in the user identification record before `MQCONN`
//! (`security_parameters.rs`).

use std::collections::BTreeMap;
use std::io::BufReader;
use std::time::Duration;

use net::ceiling;
use transport::Login;
use transport::error::{Result, classify, protocol_error};
use transport::pool::{Pooled, alive, quiet};

use crate::descriptor::{
    GET_FAIL_IF_QUIESCING, GET_SYNCPOINT, GET_WAIT, InitialData, MQGMO_LENGTH, MQMD_LENGTH,
    MessageDescriptor, OPEN_FAIL_IF_QUIESCING, OPEN_OUTPUT, PUT_FAIL_IF_QUIESCING, PUT_SYNCPOINT,
    decode_options, encode_get_options, encode_object, encode_put_options, fixed,
};
use crate::refusal::{judge, not_authorized, reason_error, unanswered};
use crate::security_parameters;
use crate::segment::{
    ApiHeader, CONNECTION_AUTHENTICATION, INITIAL_DATA, MQBACK, MQCLOSE, MQCMIT, MQCONN, MQDISC,
    MQGET, MQOPEN, MQPUT, REPLY, Segment, read_segment, write_segment,
};
use crate::wire::Wire;

/// The largest message a queue manager carries unless told otherwise:
/// four mebibytes, `MAXMSGL` as MQ ships it.
pub const DEFAULT_MAX_MESSAGE: u32 = 4 * 1024 * 1024;

/// `MQRC_NO_MSG_AVAILABLE`.
pub const NO_MESSAGE: u32 = 2033;
/// `MQRC_MSG_TOO_BIG_FOR_Q_MGR`.
pub const TOO_BIG: u32 = 2031;
/// `MQRC_Q_MGR_NAME_ERROR`.
pub const QUEUE_MANAGER_NAME_ERROR: u32 = 2058;
/// `MQRC_UNKNOWN_OBJECT_NAME`.
pub const UNKNOWN_OBJECT: u32 = 2085;
/// `MQRC_HOBJ_ERROR`.
pub const HANDLE_ERROR: u32 = 2019;
/// `MQRC_NOT_AUTHORIZED`.
pub const NOT_AUTHORIZED: u32 = 2035;

/// What a conversation with a queue manager opens with.
#[derive(Clone, Copy, Debug)]
pub struct Opening<'a> {
    /// The queue manager connected to.
    pub queue_manager: &'a str,
    /// The server-connection channel connected on.
    pub channel: &'a str,
    /// The application connecting, as `MQCONN` names it.
    pub application: &'a str,
    /// How long a reply is waited on beyond what a call itself waits.
    pub timeout: Option<Duration>,
    /// The user and password the user identification record presents,
    /// where one is.
    pub login: Option<&'a Login>,
}

#[derive(Debug)]
pub struct Client {
    /// The conversation, read buffered and written through.
    wire: BufReader<Wire>,
    request: u32,
    max_message: u32,
    queue_manager: String,
    /// The queues [`Client::held`] opened, by name and options, with their
    /// handles: opened once on a connection and kept while it is.
    held: BTreeMap<(String, u32), u32>,
    /// The descriptor, as it came, of the message a get under syncpoint
    /// opened a unit of work with that is neither committed nor backed out.
    unit: Option<Box<[u8]>>,
    /// How long a reply is waited on beyond what the call itself waits.
    timeout: Option<Duration>,
}

impl Client {
    /// Connect on `wire` as `opening` says: the initial data, the user
    /// identification record where a login is presented, then `MQCONN`.
    ///
    /// # Errors
    /// Where the initial data was not answered — said for what the channel
    /// speaks, in the clear or in TLS — or the queue manager refused the
    /// connection: `2035` said for the login presented, or none.
    pub fn connect(wire: Wire, opening: &Opening<'_>) -> Result<Self> {
        let guarded = wire.guarded();
        // Advertise the room the wire actually has, including space for
        // the descriptor and options. The manager may negotiate less.
        let capacity = net::MAX_BODY.saturating_sub(crate::segment::MAX_TRANSMISSION);
        let max_message = u32::try_from(capacity).unwrap_or(u32::MAX);
        let mut client = Self {
            wire: BufReader::new(wire),
            request: 0,
            max_message,
            queue_manager: opening.queue_manager.to_string(),
            held: BTreeMap::new(),
            unit: None,
            timeout: opening.timeout,
        };
        let mine = InitialData {
            max_message,
            channel: opening.channel.to_string(),
            queue_manager: opening.queue_manager.to_string(),
        };
        let answer = client
            .call(INITIAL_DATA, mine.encode())
            .map_err(|failure| unanswered(&failure, guarded))?;
        let theirs = InitialData::decode(&answer.body)?;
        client.max_message = client.max_message.min(theirs.max_message);
        if let Some(login) = opening.login {
            client.request = client.request.wrapping_add(1);
            let record = security_parameters::encode(login)?;
            let segment = Segment::new(CONNECTION_AUTHENTICATION, 1, client.request, record);
            write_segment(client.wire.get_mut(), &segment)?;
        }
        let mut body = ApiHeader::call(0).encode().to_vec();
        body.extend(fixed(opening.queue_manager, 48));
        body.extend(fixed(opening.application, 28));
        body.extend_from_slice(&application_type().to_be_bytes());
        body.extend_from_slice(&[0u8; 32]);
        body.extend_from_slice(&0u32.to_be_bytes());
        let reply = client.call(MQCONN, body)?;
        let (header, _) = ApiHeader::decode(&reply.body)?;
        if header.reason == NOT_AUTHORIZED {
            return Err(not_authorized(opening.login));
        }
        judge(&header)?;
        Ok(client)
    }

    /// The largest message the two sides agreed to carry.
    #[must_use]
    pub const fn max_message(&self) -> u32 {
        self.max_message
    }

    /// The queue manager this client is connected to.
    #[must_use]
    pub fn queue_manager(&self) -> &str {
        &self.queue_manager
    }

    /// Open `queue` with `options`, and take its handle.
    ///
    /// # Errors
    /// Where the queue manager refused: an unknown queue is `MQRC 2085`.
    pub fn open(&mut self, queue: &str, options: u32) -> Result<u32> {
        let mut body = ApiHeader::call(0).encode().to_vec();
        body.extend_from_slice(&encode_object(queue));
        body.extend_from_slice(&options.to_be_bytes());
        let reply = self.call(MQOPEN, body)?;
        let (header, _) = ApiHeader::decode(&reply.body)?;
        judge(&header)?;
        Ok(header.handle)
    }

    /// The handle of `queue` opened with `options` on this connection:
    /// opened on the first ask and kept for every ask after, so a kept
    /// connection puts or gets without an MQOPEN and MQCLOSE a message.
    ///
    /// # Errors
    /// As [`Client::open`], on the first ask.
    pub fn held(&mut self, queue: &str, options: u32) -> Result<u32> {
        let key = (queue.to_string(), options);
        if let Some(handle) = self.held.get(&key) {
            return Ok(*handle);
        }
        let handle = self.open(queue, options)?;
        self.held.insert(key, handle);
        Ok(handle)
    }

    /// Put `bytes` as one message on `handle` under `descriptor`, and take
    /// the id the message carries.
    ///
    /// # Errors
    /// Where the message is over what was agreed, or the queue manager
    /// refused.
    pub fn put(
        &mut self,
        handle: u32,
        bytes: &[u8],
        descriptor: &MessageDescriptor,
    ) -> Result<[u8; 24]> {
        self.put_as(handle, &descriptor.encode(), PUT_FAIL_IF_QUIESCING, bytes)
    }

    /// Put the message of the open unit of work, `bytes`, on `queue` under
    /// the descriptor it was got with — its id, format, character set and
    /// persistence as its application put it — and commit the two together:
    /// it leaves the one queue as it lands on the other, or neither.
    ///
    /// # Errors
    /// Where no unit is open, or the queue manager refused: the unit stays
    /// open, and a connection let go backs it out.
    pub fn set_aside(&mut self, queue: &str, bytes: &[u8]) -> Result<()> {
        let descriptor = self
            .unit
            .clone()
            .ok_or_else(|| protocol_error("no message was got to set aside"))?;
        let handle = self.held(queue, OPEN_OUTPUT | OPEN_FAIL_IF_QUIESCING)?;
        let options = PUT_SYNCPOINT | PUT_FAIL_IF_QUIESCING;
        self.put_as(handle, &descriptor, options, bytes)?;
        self.commit()
    }

    /// The one MQPUT: `bytes` on `handle` under `descriptor`, an `MQMD`.
    fn put_as(
        &mut self,
        handle: u32,
        descriptor: &[u8],
        options: u32,
        bytes: &[u8],
    ) -> Result<[u8; 24]> {
        let too_big = |message: &str| reason_error(TOO_BIG, message);
        ceiling::within(
            bytes.len(),
            self.max_message as usize,
            "the queue manager carries",
        )
        .map_err(|refused| too_big(&refused.message))?;
        // Under a u32 ceiling, so the length the options carry holds it.
        let length = u32::try_from(bytes.len()).map_err(|over| too_big(&over.to_string()))?;
        let mut body = ApiHeader::call(handle).encode().to_vec();
        body.extend_from_slice(descriptor);
        body.extend_from_slice(&encode_put_options("", options, length));
        body.extend_from_slice(bytes);
        let reply = self.call(MQPUT, body)?;
        let (header, rest) = ApiHeader::decode(&reply.body)?;
        judge(&header)?;
        let (descriptor, _) = MessageDescriptor::decode(rest)?;
        Ok(descriptor.message_id)
    }

    /// Get the next message on `handle` under syncpoint: its id and its
    /// bytes, or `None` where the queue is still empty after `wait`. An
    /// empty queue is waited on by the queue manager (`MQGMO_WAIT`, the
    /// wait interval in milliseconds), and a message put meanwhile comes at
    /// once; a zero `wait` answers at once. The reply is read for `wait`
    /// beyond the connection's timeout. The message leaves the queue only
    /// at [`Client::commit`]; [`Client::back_out`], or a connection that
    /// breaks first, puts it back.
    ///
    /// # Errors
    /// Where the queue manager refused for a reason other than an empty
    /// queue.
    pub fn get(
        &mut self,
        handle: u32,
        wait: Duration,
    ) -> Result<Option<(MessageDescriptor, Vec<u8>)>> {
        let mut body = ApiHeader::call(handle).encode().to_vec();
        body.extend_from_slice(&MessageDescriptor::datagram("").encode());
        let mut options = GET_SYNCPOINT | GET_FAIL_IF_QUIESCING;
        if !wait.is_zero() {
            options |= GET_WAIT;
        }
        // MQ's wait interval is a signed 32-bit count of milliseconds: a
        // longer wait is the longest it counts.
        let interval = i32::try_from(wait.as_millis())
            .unwrap_or(i32::MAX)
            .unsigned_abs();
        body.extend_from_slice(&encode_get_options("", options, interval, self.max_message));
        // A ceiling: a wait past what a Duration holds is as long as a read
        // can be told to wait.
        let waited = self.timeout.map(|timeout| timeout.saturating_add(wait));
        self.wire
            .get_ref()
            .socket()
            .set_read_timeout(waited)
            .map_err(|e| classify("waiting on a get", &e))?;
        let reply = self.call(MQGET, body);
        self.wire
            .get_ref()
            .socket()
            .set_read_timeout(self.timeout)
            .map_err(|e| classify("waiting on a reply", &e))?;
        let reply = reply?;
        let (header, rest) = ApiHeader::decode(&reply.body)?;
        if header.reason == NO_MESSAGE {
            return Ok(None);
        }
        judge(&header)?;
        let as_got = rest.get(..MQMD_LENGTH).unwrap_or_default();
        let (descriptor, rest) = MessageDescriptor::decode(rest)?;
        let (length, data) = decode_options(rest, *b"GMO ", MQGMO_LENGTH)?;
        let data = data
            .get(..length)
            .ok_or_else(|| protocol_error("a got message shorter than its length"))?;
        self.unit = Some(Box::from(as_got));
        Ok(Some((descriptor, data.to_vec())))
    }

    /// `MQCMIT`: every message got under syncpoint since the last commit or
    /// back out leaves its queue.
    ///
    /// # Errors
    /// Where the queue manager refused, or the connection broke: the unit
    /// is then backed out by the queue manager.
    pub fn commit(&mut self) -> Result<()> {
        self.settle(MQCMIT)
    }

    /// `MQBACK`: every message got under syncpoint since the last commit or
    /// back out goes back on its queue, to be got again.
    ///
    /// # Errors
    /// Where the queue manager refused, or the connection broke: the unit
    /// is then backed out by the queue manager.
    pub fn back_out(&mut self) -> Result<()> {
        self.settle(MQBACK)
    }

    /// Whether a get under syncpoint has opened a unit of work that is
    /// neither committed nor backed out.
    #[must_use]
    pub const fn in_unit(&self) -> bool {
        self.unit.is_some()
    }

    fn settle(&mut self, kind: u8) -> Result<()> {
        let reply = self.call(kind, ApiHeader::call(0).encode().to_vec())?;
        judge(&ApiHeader::decode(&reply.body)?.0)?;
        self.unit = None;
        Ok(())
    }

    /// Close `handle`.
    ///
    /// # Errors
    /// Where the queue manager refused.
    pub fn close(&mut self, handle: u32) -> Result<()> {
        let mut body = ApiHeader::call(handle).encode().to_vec();
        body.extend_from_slice(&0u32.to_be_bytes());
        let reply = self.call(MQCLOSE, body)?;
        judge(&ApiHeader::decode(&reply.body)?.0)
    }

    /// Disconnect, and let the connection go.
    ///
    /// # Errors
    /// Where the connection broke before the reply.
    pub fn disconnect(mut self) -> Result<()> {
        let body = ApiHeader::call(0).encode().to_vec();
        let reply = self.call(MQDISC, body)?;
        judge(&ApiHeader::decode(&reply.body)?.0)
    }

    fn call(&mut self, kind: u8, body: Vec<u8>) -> Result<Segment> {
        // A request id names a reply among the few in flight; it wraps on a
        // connection kept past four billion calls rather than panic.
        self.request = self.request.wrapping_add(1);
        write_segment(
            self.wire.get_mut(),
            &Segment::new(kind, 1, self.request, body),
        )?;
        let reply = read_segment(&mut self.wire)?
            .ok_or_else(|| protocol_error("the queue manager closed without replying"))?;
        let expected = if kind == INITIAL_DATA {
            kind
        } else {
            kind | REPLY
        };
        if reply.kind != expected && reply.kind != kind {
            return Err(protocol_error(format!(
                "a {:#04x} segment where a {expected:#04x} reply was due",
                reply.kind
            )));
        }
        Ok(reply)
    }
}

impl Pooled for Client {
    /// While the queue manager has not closed the connection: in TLS, while
    /// it has sent nothing either, since a queue manager that ends a
    /// guarded conversation sends its `close_notify` before it closes.
    fn usable(&mut self) -> bool {
        let wire = self.wire.get_ref();
        if wire.guarded() {
            quiet(wire.socket())
        } else {
            alive(wire.socket())
        }
    }
}

/// `MQAT_WINDOWS_NT` or `MQAT_UNIX`, whichever this build is.
fn application_type() -> u32 {
    if cfg!(windows) { 11 } else { 6 }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_queue_manager_that_is_not_there_is_retryable() {
        let address = net::fixture::unheld().to_string();
        let error = crate::protection::Protection::clear()
            .wire(&address, None)
            .expect_err("refused");
        assert!(error.retryable, "{error}");
    }
}
