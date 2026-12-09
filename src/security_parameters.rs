//! The user identification record: the user and password a client
//! presents to a queue manager that checks them (`CONNAUTH`), the MQI's
//! connection security parameters (`MQCSP`) as the client protocol
//! carries them.
//!
//! The client sends them in a segment of their own,
//! [`crate::segment::CONNECTION_AUTHENTICATION`], after the initial data
//! and before `MQCONN`, which the queue manager answers alone: `2035`,
//! `MQRC_NOT_AUTHORIZED`, where it refuses them or demands them of a
//! client that sent none. The segment carries `CAUT`, the authentication
//! type — a user and a password, `MQCSP_AUTH_USER_ID_AND_PWD` — the most
//! each may be and the length of each, then the user and the password, as
//! Wireshark's dissector of the protocol reads them (`packet-mq.c`). The
//! password travels inside the channel's TLS alone: a Location presents
//! one only where its channel names a `CipherSpec`.

use net::login::Offered;
use transport::Login;
use transport::error::{Result, protocol_error};

use crate::segment::be32;

/// The eyecatcher the record opens with.
const EYECATCHER: &[u8; 4] = b"CAUT";
/// `MQCSP_AUTH_USER_ID_AND_PWD`: a user and a password.
const USER_AND_PASSWORD: u32 = 1;
/// The eyecatcher and five lengths before the user.
const FIXED: usize = 24;

/// The record presenting `login`.
///
/// # Errors
///
/// Where the user or the password is longer than the record's lengths count.
pub fn encode(login: &Login) -> Result<Vec<u8>> {
    let (user, password) = (login.user.as_bytes(), login.password.as_bytes());
    let length = |bytes: &[u8], what: &str| {
        u32::try_from(bytes.len())
            .map(u32::to_be_bytes)
            .map_err(|_| protocol_error(format!("{what} longer than the record counts")))
    };
    let (user_length, password_length) = (length(user, "a user")?, length(password, "a password")?);
    let mut out = Vec::with_capacity(FIXED + user.len() + password.len());
    out.extend_from_slice(EYECATCHER);
    out.extend_from_slice(&USER_AND_PASSWORD.to_be_bytes());
    out.extend_from_slice(&user_length);
    out.extend_from_slice(&password_length);
    out.extend_from_slice(&user_length);
    out.extend_from_slice(&password_length);
    out.extend_from_slice(user);
    out.extend_from_slice(password);
    Ok(out)
}

/// The user and password `body` presents, as a queue manager reads them:
/// the login it asks its check of.
///
/// # Errors
///
/// Where the record is not `CAUT`, presents something other than a user
/// and a password, or is shorter than the lengths it gives.
pub fn decode(body: &[u8]) -> Result<Offered<'_>> {
    let fixed = body
        .get(..FIXED)
        .filter(|fixed| fixed.starts_with(EYECATCHER))
        .ok_or_else(|| protocol_error("a user identification record that is not CAUT"))?;
    if be32(&fixed[4..8]) != USER_AND_PASSWORD {
        return Err(protocol_error(
            "a user identification record presenting no user and password",
        ));
    }
    let user = be32(&fixed[16..20]) as usize;
    let password = be32(&fixed[20..24]) as usize;
    let text = |from: usize, length: usize| {
        body.get(from..from.saturating_add(length))
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
            .ok_or_else(|| protocol_error("a user identification record shorter than it says"))
    };
    Ok(Offered {
        user: text(FIXED, user)?,
        secret: text(FIXED.saturating_add(user), password)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_user_and_password_round_trip_and_a_short_record_is_refused() {
        let login = Login::new("xmip", "drawn-0123");
        let record = encode(&login).expect("encode");
        assert_eq!(&record[..4], b"CAUT");
        assert_eq!(record.len(), FIXED + 4 + 10);
        let offered = decode(&record).expect("read");
        assert_eq!((offered.user, offered.secret), ("xmip", "drawn-0123"));
        let short = &record[..record.len() - 1];
        assert!(
            decode(short)
                .expect_err("short")
                .message
                .contains("shorter")
        );
        assert!(decode(b"CAUX").is_err(), "not CAUT");
        let mut other = record.clone();
        other[7] = 2;
        assert!(
            decode(&other)
                .expect_err("another type")
                .message
                .contains("no user")
        );
    }
}
