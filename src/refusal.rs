//! What a queue manager's refusal means, in words: a reason code judged
//! for resilience, `2035` said for the login presented or none, and initial
//! data unanswered said for what the channel speaks.

use std::borrow::Cow;

use transport::Login;
use transport::error::{Result, TransportError};

use crate::client::NOT_AUTHORIZED;
use crate::declaration::CIPHER_SPEC;
use crate::segment::ApiHeader;

/// The reply `header` judged: its reason, where it failed.
///
/// # Errors
///
/// Where the call did not complete: its reason code.
pub(crate) fn judge(header: &ApiHeader) -> Result<()> {
    (header.completion == 0).ok_or_else(|| reason_error(header.reason, "the queue manager refused"))
}

/// What a reason code means to resilience: a queue manager not available,
/// a broken connection or a full queue will clear; the rest will not.
#[must_use]
pub(crate) fn reason_error(reason: u32, context: &str) -> TransportError {
    let retryable = matches!(reason, 2009 | 2053 | 2059 | 2080 | 2161 | 2162 | 2195);
    TransportError {
        message: format!("{context}: MQRC {reason}"),
        retryable,
    }
}

/// The initial data unanswered, said for what the channel speaks: a queue
/// manager whose channel names a `CipherSpec` hangs up on a client in the
/// clear, and one in the clear, or naming another, ends a client's TLS.
#[must_use]
pub(crate) fn unanswered(failure: &TransportError, guarded: bool) -> TransportError {
    let said = if guarded {
        Cow::Borrowed(
            "the queue manager did not take this Location's TLS: its channel names another \
             CipherSpec (SSLCIPH) or none, or it refused the certificate presented, or demanded \
             one where none was",
        )
    } else {
        Cow::Owned(format!(
            "the queue manager did not answer in the clear: where its channel names a \
             CipherSpec (SSLCIPH), the Location names the same in \"{}\"",
            CIPHER_SPEC.name
        ))
    };
    TransportError {
        message: format!("{said} ({})", failure.message),
        retryable: failure.retryable,
    }
}

/// `2035` at `MQCONN`, said for the login presented, or that none was.
#[must_use]
pub(crate) fn not_authorized(login: Option<&Login>) -> TransportError {
    let said = login.map_or(
        Cow::Borrowed(
            "the queue manager did not authorize the connection: it demands a user and password \
             (MQCSP), which this Location presents none of, or refuses its certificate",
        ),
        |login| {
            Cow::Owned(format!(
                "the queue manager refused the user '{}' and the password presented in the user \
                 identification record (MQCSP)",
                login.user
            ))
        },
    );
    reason_error(NOT_AUTHORIZED, &said)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::UNKNOWN_OBJECT;

    #[test]
    fn a_reason_is_judged_for_resilience_and_2035_said_for_its_login() {
        assert!(
            reason_error(2059, "connecting").retryable,
            "not available yet"
        );
        assert!(reason_error(2053, "putting").retryable, "queue full");
        assert!(!reason_error(UNKNOWN_OBJECT, "opening").retryable);
        assert!(!reason_error(2035, "opening").retryable, "not authorized");
        assert!(reason_error(2085, "x").message.contains("MQRC 2085"));
        let login = Login::new("xmip", "drawn");
        let refused = not_authorized(Some(&login));
        assert!(refused.message.contains("'xmip'"), "{refused}");
        assert!(!refused.message.contains("drawn"), "never the password");
        assert!(not_authorized(None).message.contains("presents none"));
        assert!(!refused.retryable);
        let cut = TransportError::retryable("reading a segment: reset");
        let said = unanswered(&cut, false);
        assert!(said.retryable, "a broken connection stays retryable");
        assert!(said.message.contains("\"cipher_spec\""), "{said}");
    }
}
