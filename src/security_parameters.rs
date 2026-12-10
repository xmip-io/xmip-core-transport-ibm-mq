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
use transport::error::{Result, fitting, protocol_error};

use crate::segment::be32_at;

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
pub(crate) fn encode(login: &Login) -> Result<Vec<u8>> {
    let (user, password) = (login.user.as_bytes(), login.password.as_bytes());
    let length = |bytes: &[u8], what: &str| {
        fitting(
            bytes.len(),
            format_args!("{what} longer than the record counts"),
        )
        .map(u32::to_be_bytes)
    };
    let (user_length, password_length) = (length(user, "a user")?, length(password, "a password")?);
    // One allocation of the record's whole length.
    Ok([
        EYECATCHER.as_slice(),
        &USER_AND_PASSWORD.to_be_bytes(),
        &user_length,
        &password_length,
        &user_length,
        &password_length,
        user,
        password,
    ]
    .concat())
}

/// The user and password `body` presents, as a queue manager reads them:
/// the login it asks its check of.
///
/// # Errors
///
/// Where the record is not `CAUT`, presents something other than a user
/// and a password, or is shorter than the lengths it gives.
pub(crate) fn decode(body: &[u8]) -> Result<Offered<'_>> {
    let (fixed, rest) = body
        .split_at_checked(FIXED)
        .filter(|(fixed, _)| fixed.starts_with(EYECATCHER))
        .ok_or_else(|| protocol_error("a user identification record that is not CAUT"))?;
    if be32_at(fixed, 4)? != USER_AND_PASSWORD {
        return Err(protocol_error(
            "a user identification record presenting no user and password",
        ));
    }
    let short = || protocol_error("a user identification record shorter than it says");
    let (user, rest) = rest
        .split_at_checked(be32_at(fixed, 16)? as usize)
        .ok_or_else(short)?;
    let password = rest.get(..be32_at(fixed, 20)? as usize).ok_or_else(short)?;
    Ok(Offered {
        user: text(user)?,
        secret: text(password)?,
    })
}

/// A user or a password as the text it is, or why it is not.
fn text(bytes: &[u8]) -> Result<&str> {
    str::from_utf8(bytes).map_err(|e| {
        protocol_error(format!(
            "a user identification record whose text is not UTF-8: {e}"
        ))
    })
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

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
        assert_matches!(decode(b"CAUX"), Err(_), "not CAUT");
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
