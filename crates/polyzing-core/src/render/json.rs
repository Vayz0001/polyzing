//! The canonical `polyzing.alert/v1` body per transition, with the full catalog `facts` (A §7.5).
//!
//! The payload itself is [`alert_v1`]; this module applies a route's [`MachineFormat`], whose
//! only option adds the event. A Human format's `style` and `fields` have no way in.

use serde_json::Value;

use crate::event::alert::AlertTransition;
use crate::event::envelope::Envelope;
use crate::event::json::{JsonError, alert_v1, canonical};
use crate::render::format::{MachineFormat, RenderError};

impl From<JsonError> for RenderError {
    fn from(error: JsonError) -> Self {
        match error {
            JsonError::TimeOutOfRange => Self::TimeOutOfRange,
        }
    }
}

/// The `polyzing.alert/v1` payload of `transition`: always the full `facts`, and `event` only
/// when `format` includes it.
///
/// # Errors
///
/// [`RenderError::MissingEvent`] when `format` includes the event and `event` is `None`;
/// [`RenderError::TimeOutOfRange`] for a time RFC 3339 cannot write.
pub fn alert_payload(
    transition: &AlertTransition,
    format: MachineFormat,
    event: Option<&Envelope>,
) -> Result<Value, RenderError> {
    let event = if format.include_event {
        Some(event.ok_or(RenderError::MissingEvent)?)
    } else {
        None
    };
    Ok(alert_v1(transition, event)?)
}

/// The webhook body of [`alert_payload`]: compact JSON with sorted keys, the same bytes on
/// every retry.
///
/// # Errors
///
/// As [`alert_payload`].
pub fn alert_body(
    transition: &AlertTransition,
    format: MachineFormat,
    event: Option<&Envelope>,
) -> Result<Vec<u8>, RenderError> {
    Ok(canonical(&alert_payload(transition, format, event)?))
}
