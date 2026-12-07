//! Connector and system events, connector dedup, the retention marks of the two streams, and the
//! opaque cursor that pull and SSE hand out (A §3.7, §7.6, §8.1).
//!
//! Events are written only by `commit_batch` (`BatchItem::Event`).

use std::fmt;
use std::future::Future;
use std::num::NonZeroU32;
use std::str::FromStr;

use polyzing_core::clock::UtcMillis;
use polyzing_core::event::connector::DedupKey;
use polyzing_core::event::fact::{ContentHash, FactKey};
use polyzing_core::ids::{EventId, Seq, SourceId, TenantId};
use polyzing_core::severity::Severity;
use serde_json::Value;

use crate::error::StoreResult;

/// An event to record in a batch: a tenant's connector or system event (`events`, with a
/// `seq`), or a public fact an alert references or a followed wallet is part of
/// (`public_events`).
///
/// A tenant event conflicts with a committed one of the same id, fact key, or tenant, source
/// and client dedup key. A public fact keeps one row per content of a revision: it conflicts
/// with a committed one of the same fact key, revision and content hash under another id, or of
/// the same id with other content. The same row again changes nothing, so a batch can write the
/// stored row it names and restore it if the pruner removed it since the engine read it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewEvent {
    /// The event's id.
    pub id: EventId,
    /// Whose event it is and where it came from.
    pub origin: EventOrigin,
    /// The fact it reports: `evt:<id>` for tenant events.
    pub fact_key: FactKey,
    /// The fact's revision.
    pub revision: u16,
    /// The connector's `kind`, the `system.*` kind, or a public fact's type name.
    pub kind: String,
    /// When it happened.
    pub occurred_at: UtcMillis,
    /// When PolyZing received it.
    pub observed_at: UtcMillis,
    /// Its `polyzing.event/v1` payload.
    pub payload: Value,
    /// The hash of its content, which tells a duplicate from a conflict (A §3.7).
    pub content_hash: ContentHash,
}

/// Whose event a [`NewEvent`] is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EventOrigin {
    /// A connector source's event. A client `dedup_key` is unique per tenant and source while
    /// the event is retained; a server-assigned key never matches another event.
    Connector {
        /// The tenant.
        tenant: TenantId,
        /// The source, from the API key that sent it.
        source: SourceId,
        /// The event's dedup key.
        dedup_key: DedupKey,
        /// Its severity.
        severity: Severity,
    },
    /// An event PolyZing raised about the tenant.
    System {
        /// The tenant.
        tenant: TenantId,
        /// Its severity.
        severity: Severity,
    },
    /// Public market data, shared by every tenant.
    Public,
}

/// A stored connector or system event as pull, SSE, explain and the inbox read it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredEvent {
    /// The tenant.
    pub tenant: TenantId,
    /// The event's id.
    pub id: EventId,
    /// Its commit order.
    pub seq: Seq,
    /// The connector source; `None` for a system event.
    pub source: Option<SourceId>,
    /// The client's dedup key, when it sent one.
    pub dedup_key: Option<DedupKey>,
    /// Its fact key, `evt:<id>`.
    pub fact_key: FactKey,
    /// The connector's `kind` or the `system.*` kind.
    pub kind: String,
    /// Its severity.
    pub severity: Severity,
    /// When it happened.
    pub occurred_at: UtcMillis,
    /// When PolyZing received it.
    pub observed_at: UtcMillis,
    /// Its `polyzing.event/v1` payload.
    pub payload: Value,
    /// The hash of its content.
    pub content_hash: ContentHash,
}

/// A stored public fact's event row: one per content of a fact revision, under the id of the
/// envelope that first carried that content. Transitions name it by that id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredPublicEvent {
    /// The row's id.
    pub id: EventId,
    /// The fact.
    pub fact_key: FactKey,
    /// Its revision.
    pub revision: u16,
    /// The fact's type name.
    pub kind: String,
    /// When it happened.
    pub occurred_at: UtcMillis,
    /// When PolyZing received the sighting that stored it.
    pub observed_at: UtcMillis,
    /// Its `polyzing.event/v1` payload.
    pub payload: Value,
    /// The hash of its content.
    pub content_hash: ContentHash,
}

impl StoredPublicEvent {
    /// The row as a batch writes it again: the same id and payload.
    #[must_use]
    pub fn into_event(self) -> NewEvent {
        NewEvent {
            id: self.id,
            origin: EventOrigin::Public,
            fact_key: self.fact_key,
            revision: self.revision,
            kind: self.kind,
            occurred_at: self.occurred_at,
            observed_at: self.observed_at,
            payload: self.payload,
            content_hash: self.content_hash,
        }
    }
}

/// One connector dedup key to look up: tenant, source and `dedup_key`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DedupLookup {
    /// The tenant.
    pub tenant: TenantId,
    /// The source.
    pub source: SourceId,
    /// The key. A server-assigned key never has a hit.
    pub key: DedupKey,
}

/// A retained event found under a looked-up dedup key: the key, the event's id and its content
/// hash, from which the engine tells a duplicate from a conflict.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DedupHit {
    /// The key that was looked up.
    pub lookup: DedupLookup,
    /// The retained event.
    pub event: EventId,
    /// Its content hash.
    pub content_hash: ContentHash,
}

/// Filters of the event pull and stream: kinds (exact or trailing glob) and sources (A §8.1).
/// An empty list selects everything.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EventFilter {
    /// Events whose kind matches any of these.
    pub kinds: Vec<KindPattern>,
    /// Events from any of these connector sources.
    pub sources: Vec<SourceId>,
}

/// A kind filter: `deploy.finished` matches that kind only, `deploy.*` every kind starting with
/// `deploy.`, and `*` every kind.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum KindPattern {
    /// This kind.
    Exact(String),
    /// Every kind starting with this text.
    Prefix(String),
}

/// A kind filter that is not 1 to 64 of `a-z`, `0-9`, `_`, `.` and `-` with an optional
/// trailing `*`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[error("a kind filter is 1 to 64 of a-z, 0-9, _, . and -, optionally ending in *")]
pub struct BadKindPattern;

impl FromStr for KindPattern {
    type Err = BadKindPattern;

    fn from_str(text: &str) -> Result<Self, BadKindPattern> {
        let (body, glob) = text
            .strip_suffix('*')
            .map_or((text, false), |body| (body, true));
        let allowed = |byte: u8| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'.' | b'-')
        };
        if text.len() > 64 || (body.is_empty() && !glob) || !body.bytes().all(allowed) {
            return Err(BadKindPattern);
        }
        let body = body.to_owned();
        Ok(if glob {
            Self::Prefix(body)
        } else {
            Self::Exact(body)
        })
    }
}

/// The two streams a cursor reads (A §7.6). Each has its own retention mark per tenant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StreamTopic {
    /// Alert transitions.
    Alerts,
    /// Connector and system events.
    Events,
}

impl StreamTopic {
    /// The stored name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Alerts => "alerts",
            Self::Events => "events",
        }
    }
}

/// The opaque cursor of pull and SSE (the SSE `id:`, `Last-Event-ID` and `?after=`): a `seq`,
/// written `c1_` and 16 lowercase hex digits so clients never read a number into it. The `c1`
/// names the format, so a later one can be told apart. One cursor has one text form.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeqCursor(Seq);

/// Text that is not a [`SeqCursor`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[error("not a cursor this server handed out")]
pub struct BadCursor;

impl SeqCursor {
    /// The cursor before every row.
    pub const START: Self = Self(Seq::ZERO);

    const PREFIX: &'static str = "c1_";

    /// The cursor after `seq`.
    #[must_use]
    pub const fn after(seq: Seq) -> Self {
        Self(seq)
    }

    /// The `seq` rows must be above.
    #[must_use]
    pub const fn seq(self) -> Seq {
        self.0
    }
}

impl fmt::Display for SeqCursor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{:016x}", Self::PREFIX, self.0.get())
    }
}

impl FromStr for SeqCursor {
    type Err = BadCursor;

    fn from_str(text: &str) -> Result<Self, BadCursor> {
        let digits = text.strip_prefix(Self::PREFIX).ok_or(BadCursor)?;
        let canonical = digits.len() == 16
            && digits
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !canonical {
            return Err(BadCursor);
        }
        let value = i64::from_str_radix(digits, 16).map_err(|_| BadCursor)?;
        Seq::new(value).map(Self).ok_or(BadCursor)
    }
}

/// Reads of connector and system events.
pub trait EventStore: Send + Sync {
    /// The retained events under `keys`, across tenants, in one query on the engine's reader
    /// (A §6.7 step 1). A key with no retained event has no hit; an event older than the
    /// retention period is not retained, so its key is free again (A §8.2).
    fn lookup_dedup(
        &self,
        keys: &[DedupLookup],
    ) -> impl Future<Output = StoreResult<Vec<DedupHit>>> + Send;

    /// The stored public event rows of the facts among `keys`, every revision and content, in
    /// one query on the engine's reader (A §6.7 step 1), each row once and in no particular
    /// order. The engine names the row a content already has instead of inserting another, and
    /// writes it again in its batch, so a row pruned since this read is restored.
    fn public_events_for_facts(
        &self,
        keys: &[FactKey],
    ) -> impl Future<Output = StoreResult<Vec<StoredPublicEvent>>> + Send;

    /// The tenant's events with `seq` greater than `after` that pass `filter`, in `seq` order,
    /// at most `limit`. A cursor never skips a row however control and facts commits interleave
    /// (A §7.6).
    ///
    /// A caller that merges both topics into one cursor (SSE, U18) must not skip a row committed
    /// between its reads of the two topics: it reads the writer's high-water `seq` first, drops
    /// rows above it, and advances the cursor only to the lowest of that high-water mark and the
    /// last `seq` of any topic that returned a full page. U18's acceptance covers event 11 and
    /// transition 12 committing between the two reads while one topic returns a full page.
    fn events_after(
        &self,
        tenant: TenantId,
        after: Seq,
        filter: &EventFilter,
        limit: NonZeroU32,
    ) -> impl Future<Output = StoreResult<Vec<StoredEvent>>> + Send;

    /// The tenant's events that occurred in `[from, to)`, in `seq` order, at most `limit`: the
    /// first ones the engine committed, so a backdated event committed later never displaces
    /// them. Dry runs read stored events through this and decide them in that order (A §6.8,
    /// U48).
    fn events_between(
        &self,
        tenant: TenantId,
        from: UtcMillis,
        to: UtcMillis,
        limit: NonZeroU32,
    ) -> impl Future<Output = StoreResult<Vec<StoredEvent>>> + Send;

    /// One event of the tenant.
    fn event(
        &self,
        tenant: TenantId,
        id: EventId,
    ) -> impl Future<Output = StoreResult<Option<StoredEvent>>> + Send;

    /// Which of `ids` are stored events of the tenant, in one read however many there are, in no
    /// particular order and each at most once. An id of another tenant, or of no event, is not
    /// among them.
    fn events_present(
        &self,
        tenant: TenantId,
        ids: &[EventId],
    ) -> impl Future<Output = StoreResult<Vec<EventId>>> + Send;

    /// The highest `seq` the pruner has removed from the tenant's `topic`, or `None` before
    /// its first prune. A cursor below it gets a `gap` event with a restart cursor (A §7.6).
    fn pruned_through(
        &self,
        tenant: TenantId,
        topic: StreamTopic,
    ) -> impl Future<Output = StoreResult<Option<Seq>>> + Send;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kind_patterns_are_exact_or_trailing_globs() {
        let cases = [
            (
                "deploy.finished",
                KindPattern::Exact("deploy.finished".to_owned()),
            ),
            ("deploy.*", KindPattern::Prefix("deploy.".to_owned())),
            ("deploy*", KindPattern::Prefix("deploy".to_owned())),
            ("*", KindPattern::Prefix(String::new())),
            ("a_b-c.9", KindPattern::Exact("a_b-c.9".to_owned())),
        ];
        for (text, pattern) in cases {
            assert_eq!(text.parse(), Ok(pattern), "{text:?}");
        }
        let longest = "x".repeat(64);
        assert!(longest.parse::<KindPattern>().is_ok());
        let too_long = "x".repeat(65);
        for bad in [
            "",
            "**",
            "*.deploy",
            "de*ploy",
            "Deploy",
            "deploy finished",
            too_long.as_str(),
        ] {
            assert_eq!(bad.parse::<KindPattern>(), Err(BadKindPattern), "{bad:?}");
        }
    }

    #[test]
    fn topics_have_stored_names() {
        assert_eq!(StreamTopic::Alerts.as_str(), "alerts");
        assert_eq!(StreamTopic::Events.as_str(), "events");
    }
}
