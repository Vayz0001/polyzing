//! Discord responses mapped to send outcomes: 429 waits `retry_after`, 5xx and network errors
//! retry, 401, 403 and 404 disable the destination (A §7.3).
//!
//! A 2xx is sent, with the message id when the answer carries one. A 429 is a retry at Discord's
//! wait, the longer of `Retry-After` and `X-RateLimit-Reset-After`; a 429 uses none of a row's
//! tries, so the wait is at least [`MIN_RETRY_AFTER`]. 401, 403 and 404 say the webhook is gone or
//! its token revoked: the destination is disabled, so PolyZing stops sending requests Discord
//! refuses, which could get the instance's IP banned. A 5xx, 408, any other status that is not a
//! client error, a timeout and a network error are retries on the actor's schedule. Any other 4xx
//! means Discord refused this message, which would be refused again: the row fails, the
//! destination stays.
//!
//! An answer with `X-RateLimit-Remaining: 0` empties the webhook's bucket until its
//! `X-RateLimit-Reset-After`: [`bucket_wait`] reads it so the sender can hold the next message.
//! Every wait is capped at [`MAX_HOLD`].

use std::str::FromStr as _;
use std::time::Duration;

use polyzing_delivery::registry::{FailureScope, SendOutcome};
use polyzing_delivery::webhook::MIN_RETRY_AFTER;
use polyzing_net::http::{HttpError, Response, TransportError};
use polyzing_store::outbox::{DeliveryError, ExternalId};
use serde::Deserialize;
use twilight_model::id::Id;
use twilight_model::id::marker::MessageMarker;

const RETRY_AFTER: &str = "retry-after";
const RESET_AFTER: &str = "x-ratelimit-reset-after";
const REMAINING: &str = "x-ratelimit-remaining";

/// What one execute-webhook request came to.
#[must_use]
pub fn outcome(sent: &Result<Response, HttpError>) -> SendOutcome {
    let response = match sent {
        Ok(response) => response,
        Err(error) => {
            let error = match error {
                HttpError::Timeout(_) | HttpError::Transport(TransportError::Timeout) => {
                    DeliveryError::Timeout
                }
                HttpError::Transport(_)
                | HttpError::BackingOff { .. }
                | HttpError::Tls(_)
                | HttpError::Build(_)
                | HttpError::Egress(_)
                | HttpError::BodyTooLarge { .. } => DeliveryError::Network,
            };
            return SendOutcome::Retry { after: None, error };
        }
    };
    let status = response.status.as_u16();
    let error = DeliveryError::Http(status);
    match status {
        200..=299 => SendOutcome::Sent(message_id(response)),
        429 => SendOutcome::Retry {
            after: rate_limit_wait(response),
            error,
        },
        401 | 403 | 404 => SendOutcome::Permanent {
            error,
            scope: FailureScope::Destination,
        },
        400..=499 if status != 408 => SendOutcome::Permanent {
            error,
            scope: FailureScope::Delivery,
        },
        _ => SendOutcome::Retry { after: None, error },
    }
}

/// The longest wait Discord can impose on a webhook here. A larger one is a broken or hostile
/// answer: the actor tries again after this, and a row expires long before (A §7.3).
pub const MAX_HOLD: Duration = Duration::from_secs(3_600);

/// The wait a 429 asks for: the longer of `Retry-After` and `X-RateLimit-Reset-After`, or the
/// JSON body's `retry_after` when neither header is readable; from [`MIN_RETRY_AFTER`] to
/// [`MAX_HOLD`]. `None` when none is readable.
#[must_use]
pub fn rate_limit_wait(response: &Response) -> Option<Duration> {
    let waits = [RETRY_AFTER, RESET_AFTER]
        .into_iter()
        .filter_map(|name| header_seconds(response, name));
    waits
        .max()
        .or_else(|| body_retry_after(response))
        .map(bounded)
}

/// How long the webhook's bucket stays empty after `response`: its `X-RateLimit-Reset-After`
/// when `X-RateLimit-Remaining` is 0, from [`MIN_RETRY_AFTER`] to [`MAX_HOLD`]; for a 429, as
/// [`rate_limit_wait`].
#[must_use]
pub fn bucket_wait(response: &Response) -> Option<Duration> {
    if response.status.as_u16() == 429 {
        return rate_limit_wait(response);
    }
    let empty = response
        .headers
        .get(REMAINING)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|remaining| remaining.trim() == "0");
    if !empty {
        return None;
    }
    header_seconds(response, RESET_AFTER).map(bounded)
}

fn bounded(wait: Duration) -> Duration {
    wait.clamp(MIN_RETRY_AFTER, MAX_HOLD)
}

/// A 429 body's `retry_after`, decimal seconds such as `1.75`; `None` for a cut body or
/// anything but a plain decimal number. The body is at most `DISCORD_BODY_LIMIT`.
fn body_retry_after(response: &Response) -> Option<Duration> {
    /// Only the wait is read; Discord's error body has more members.
    #[derive(Deserialize)]
    struct Limited {
        retry_after: serde_json::Number,
    }
    if response.truncated {
        return None;
    }
    let limited: Limited = serde_json::from_slice(&response.body).ok()?;
    seconds(&limited.retry_after.to_string())
}

/// The id of the message a `wait=true` execution made, from the answer's `id`; `None` when the
/// answer has none or was cut.
#[must_use]
pub fn message_id(response: &Response) -> Option<ExternalId> {
    /// Only the id is read; Discord's message object has many more members, which may grow.
    #[derive(Deserialize)]
    struct Posted {
        id: Id<MessageMarker>,
    }
    if response.truncated {
        return None;
    }
    let posted: Posted = serde_json::from_slice(&response.body).ok()?;
    ExternalId::from_str(&posted.id.to_string()).ok()
}

fn header_seconds(response: &Response, name: &str) -> Option<Duration> {
    let text = response.headers.get(name)?.to_str().ok()?;
    seconds(text.trim())
}

/// Decimal seconds such as `1`, `0.25` or `1.234567`, rounded up to the millisecond. Digits
/// past what a `u64` holds are only a longer wait; the actor never waits past a row's expiry.
fn seconds(text: &str) -> Option<Duration> {
    let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
    let digits = |part: &str| part.bytes().all(|byte| byte.is_ascii_digit());
    if whole.is_empty() || !digits(whole) || !digits(fraction) {
        return None;
    }
    let Ok(secs) = whole.parse::<u64>() else {
        return Some(Duration::MAX);
    };
    let millis = fraction
        .bytes()
        .chain(std::iter::repeat(b'0'))
        .take(3)
        .fold(0_u64, |millis, digit| millis * 10 + u64::from(digit - b'0'));
    let round_up = fraction.bytes().skip(3).any(|digit| digit != b'0');
    let millis = millis + u64::from(round_up);
    Some(Duration::from_secs(secs).saturating_add(Duration::from_millis(millis)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seconds_are_decimal_and_rounded_up_to_the_millisecond() {
        for (text, millis) in [
            ("0", 0),
            ("1", 1_000),
            ("0.25", 250),
            ("1.234", 1_234),
            ("1.2341", 1_235),
            ("1.2340000", 1_234),
            ("0.0001", 1),
            ("2.", 2_000),
            ("0.999", 999),
            ("0.9991", 1_000),
        ] {
            assert_eq!(
                seconds(text),
                Some(Duration::from_millis(millis)),
                "{text:?}"
            );
        }
        assert_eq!(seconds("99999999999999999999999"), Some(Duration::MAX));
        for bad in ["", ".5", "-1", "+1", "1e3", "1.2.3", "abc", "1,5", " 1"] {
            assert_eq!(seconds(bad), None, "{bad:?}");
        }
    }
}
