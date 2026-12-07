//! The twilight-gateway connection: shard 0, no privileged intents, zlib, outbound only, so
//! buttons need no public URL (A §7.4, milestone 2).
//!
//! [`Gateway::run`] asks Discord where its gateway is (`GET /gateway/bot`, through the bot's
//! client, so the admin's `POLYZING_DISCORD_PROXY` reaches it too), then keeps shard 0 connected
//! with no intents at all: interactions reach a bot whatever its intents. twilight resumes the
//! session after a disconnect, from the `resume_gateway_url` Discord gave, and identifies again
//! when the session cannot be resumed. A gateway URL must be `wss://`; plain `ws://` is accepted
//! only while the admin replaced Discord's origin, for tests against a fake gateway.
//!
//! Each interaction is handled apart from the shard, at most [`MAX_PRESSES_IN_FLIGHT`] at once, so
//! heartbeats never wait on the store or on an answer ([`Gateway::handle`]). A button press is
//! checked for duplicates and replays (made over [`SEEN_FOR`] ago), and its principal found
//! ([`crate::authz`]) within [`AUTHORIZE_WAIT`]; a lookup that fails or takes longer is refused as
//! unavailable. A refusal is the first answer itself; one Discord does not take is not
//! counted as answered.
//! A button that may run is first deferred with an ephemeral "thinking" answer, and runs
//! ([`crate::buttons`]) only once Discord took it: a press Discord says is too late or already
//! answered changes nothing. Its outcome follows up, ephemeral, on the interaction's webhook. No
//! answer needs the bot token.
//!
//! The interaction token is in the answers' paths and in the raw interaction. No log, error or
//! `Debug` shows either: a gateway read error is logged by its kind only, never formatted, as
//! twilight's text of an event it could not read is the raw event.
//!
//! The bot token goes to the gateway's IDENTIFY and RESUME only, through twilight, whose `Debug`
//! of it is redacted; it is never logged. On stop the shard closes with code 1000 and the task
//! waits for the presses in hand, for a while. A fatal close (an invalid token, say) is logged and the task
//! idles until stop: bot posts go over HTTP and do not need the gateway.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use futures_util::StreamExt as _;
use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::seams::StopSignal;
use polyzing_net::http::{ClientKind, DiscordOrigin, HttpClient, HttpError};
use serde::Serialize;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use twilight_gateway::error::ReceiveMessageErrorType;
use twilight_gateway::{
    CloseFrame, ConfigBuilder, Event, EventTypeFlags, Intents, Message, Shard, ShardId,
    StreamExt as _,
};
use twilight_http::routing::Route;
use twilight_model::application::interaction::Interaction as TwilightInteraction;
use twilight_model::channel::message::{AllowedMentions, MessageFlags};
use twilight_model::gateway::connection_info::BotConnectionInfo;
use twilight_model::http::interaction::{
    InteractionResponse, InteractionResponseData, InteractionResponseType,
};
use twilight_model::id::Id;
use twilight_model::id::marker::InteractionMarker;
use url::Url;

use crate::authz::Authorizer;
use crate::buttons::{self, ButtonStore, Buttons, Done, Interaction, Refusal, Response};
use crate::sender::{BotReadError, BotToken, DiscordBot};

/// How long an interaction id is remembered, so a press delivered twice acts once. A press made
/// longer ago than this is a replay and dropped, as its id may be forgotten. It is the only local
/// age limit: Discord takes a first answer for 3 s only, but whether a press is too late is
/// Discord's answer to the deferral, never the host's clock, which may run a few seconds fast.
pub const SEEN_FOR: Duration = Duration::from_secs(60);

/// The most interaction ids remembered at once; past it new presses are dropped rather than a
/// fresh id forgotten.
pub const SEEN_MAX: usize = 4_096;

/// How long finding a press's principal may take in all: the guild's ownership and, for a member
/// without Manage Guild, its button allowlist. Discord takes a first answer for 3 s from the
/// press, so 2 s leaves time for the refusal to reach it; past it the press is refused as
/// unavailable, never deferred.
pub const AUTHORIZE_WAIT: Duration = Duration::from_secs(2);

/// The most presses handled at once; past it a press is dropped, unanswered.
pub const MAX_PRESSES_IN_FLIGHT: usize = 32;

/// How long a stopping gateway waits for the presses in hand before abandoning them; with
/// `CLOSE_WAIT` it fits the supervisor's 10 s shutdown limit.
pub const DRAIN_WAIT: Duration = Duration::from_secs(3);

/// The first wait before connecting again after a failed attempt; it doubles up to
/// [`MAX_RECONNECT_WAIT`].
const MIN_RECONNECT_WAIT: Duration = Duration::from_secs(1);
const MAX_RECONNECT_WAIT: Duration = Duration::from_secs(60);

/// How long a stopping shard waits for its close to go out.
const CLOSE_WAIT: Duration = Duration::from_secs(5);

/// Why the gateway could not connect. Never names the token.
#[derive(Debug, thiserror::Error)]
pub enum GatewayError {
    /// `GET /gateway/bot` failed.
    #[error("Discord did not say where its gateway is: {0}")]
    Locate(#[from] BotReadError),
    /// The gateway URL Discord gave is not `wss://` (or `ws://` while the origin is replaced).
    #[error("Discord gave a gateway URL PolyZing does not connect to")]
    Url,
}

/// Why an answer to an interaction failed. Never names the interaction token.
#[derive(Debug, thiserror::Error)]
pub enum AnswerError {
    /// twilight-http could not build it, or its path left the origin.
    #[error("the answer could not be built")]
    Build,
    /// It was not sent.
    #[error(transparent)]
    Http(#[from] HttpError),
    /// Discord refused it.
    #[error("Discord answered {0}")]
    Status(u16),
}

/// What became of one interaction.
#[derive(Debug, PartialEq, Eq)]
pub enum Handled {
    /// Not acted on and not answered.
    Ignored(Ignored),
    /// Discord refused the first answer, deferring the press: too late, already answered, or
    /// unreachable. Nothing was done.
    Unacknowledged,
    /// Answered with this outcome; a failed follow-up is logged.
    Answered(Result<Done, Refusal>),
}

/// Why an interaction was ignored.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Ignored {
    /// Not a button press: slash commands are U19's.
    NotAButton,
    /// Made longer ago than [`SEEN_FOR`]: a replay.
    Expired,
    /// Delivered before: a replay after a resume, say.
    Duplicate,
    /// [`SEEN_MAX`] presses within [`SEEN_FOR`]: dropped rather than risk acting twice.
    Busy,
    /// Outside a guild, in a guild the tenant does not own, or from no member Discord named.
    NotOwned,
}

/// The Discord gateway with its button handler.
pub struct Gateway<S> {
    bot: Arc<DiscordBot>,
    token: BotToken,
    origin: DiscordOrigin,
    clock: Arc<dyn Clock>,
    client: HttpClient,
    authorizer: Authorizer<S>,
    buttons: Buttons<S>,
    seen: Mutex<Seen>,
}

impl<S> fmt::Debug for Gateway<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Gateway")
            .field("bot", &self.bot)
            .field("origin", &self.origin)
            .finish_non_exhaustive()
    }
}

impl<S: ButtonStore + Clone + 'static> Gateway<S> {
    /// The gateway of `bot`, identifying with `token`, answering on `origin`, timed by `clock`,
    /// admitting through `authorizer` and running `buttons`.
    ///
    /// # Errors
    ///
    /// [`HttpError`] when the answering client cannot be built.
    pub fn new(
        bot: Arc<DiscordBot>,
        token: BotToken,
        origin: DiscordOrigin,
        clock: Arc<dyn Clock>,
        authorizer: Authorizer<S>,
        buttons: Buttons<S>,
    ) -> Result<Self, HttpError> {
        let client = HttpClient::new(ClientKind::Discord(origin.clone()), Arc::clone(&clock))?;
        Ok(Self {
            bot,
            token,
            origin,
            clock,
            client,
            authorizer,
            buttons,
            seen: Mutex::new(Seen::default()),
        })
    }

    /// Keeps the gateway connected and handles interactions until `stop` fires, then closes the
    /// shard and waits for the presses in hand.
    pub async fn run(self: Arc<Self>, stop: StopSignal) {
        let mut presses = JoinSet::new();
        let slots = Arc::new(Semaphore::new(MAX_PRESSES_IN_FLIGHT));
        let mut wait = MIN_RECONNECT_WAIT;
        while !stop.is_stopped() {
            let connected = tokio::select! {
                () = stop.stopped() => break,
                connected = self.connect() => connected,
            };
            match connected {
                Ok(mut shard) => {
                    if self.serve(&mut shard, &stop, &mut presses, &slots).await == Served::Fatal {
                        tracing::error!(
                            "gateway: Discord closed the connection for good (is the bot token still valid?); buttons stay off until restart"
                        );
                        stop.stopped().await;
                    }
                    break;
                }
                Err(error) => {
                    tracing::warn!(%error, ?wait, "gateway: cannot connect now; trying again");
                    tokio::select! {
                        () = stop.stopped() => break,
                        () = self.clock.sleep(wait) => {}
                    }
                    wait = (wait * 2).min(MAX_RECONNECT_WAIT);
                }
            }
        }
        let drained = async { while presses.join_next().await.is_some() {} };
        tokio::select! {
            () = drained => {}
            () = self.clock.sleep(DRAIN_WAIT) => {
                tracing::warn!("gateway: presses still in hand at stop are abandoned");
            }
        }
        presses.abort_all();
    }

    /// A shard for the gateway Discord names.
    async fn connect(&self) -> Result<Shard, GatewayError> {
        let info: BotConnectionInfo = self.bot.read(&Route::GetGatewayBot).await?;
        let url = gateway_url(&info.url, self.origin.is_replaced())?;
        let config = ConfigBuilder::new(self.token.expose().to_owned(), Intents::empty())
            .proxy_url(url)
            .build();
        Ok(Shard::with_config(ShardId::ONE, config))
    }

    /// Reads `shard` until `stop` fires or Discord closes it for good.
    async fn serve(
        self: &Arc<Self>,
        shard: &mut Shard,
        stop: &StopSignal,
        presses: &mut JoinSet<()>,
        slots: &Arc<Semaphore>,
    ) -> Served {
        loop {
            tokio::select! {
                () = stop.stopped() => {
                    close(shard, self.clock.as_ref()).await;
                    return Served::Stopped;
                }
                Some(_) = presses.join_next(), if !presses.is_empty() => {}
                item = shard.next_event(EventTypeFlags::INTERACTION_CREATE) => match item {
                    Some(Ok(Event::InteractionCreate(created))) => {
                        // A press waits for nobody: one past the limit is dropped, and Discord
                        // tells the member it failed.
                        let Ok(slot) = Arc::clone(slots).try_acquire_owned() else {
                            tracing::warn!("gateway: too many button presses at once; one is dropped");
                            continue;
                        };
                        let gateway = Arc::clone(self);
                        presses.spawn(async move {
                            gateway.handle(created.0).await;
                            drop(slot);
                        });
                    }
                    Some(Ok(_)) => {}
                    // twilight reconnects, resuming when it can, on the next read.
                    // Never the error itself: a deserializing error carries the raw event, which
                    // for an interaction holds its token and the member's data.
                    Some(Err(error)) => tracing::warn!(
                        kind = read_error_kind(error.kind()),
                        "gateway: a read failed"
                    ),
                    None => return Served::Fatal,
                },
            }
        }
    }

    /// Handles one interaction from the gateway. A button that may run is deferred first, with an
    /// ephemeral "thinking" answer, and runs only once Discord took that answer; its outcome then
    /// follows up. A refusal is the first answer itself. An ignored press is not answered.
    pub async fn handle(&self, interaction: TwilightInteraction) -> Handled {
        let Some(press) = Interaction::button(interaction) else {
            return Handled::Ignored(Ignored::NotAButton);
        };
        let now = self.clock.now();
        if now.saturating_duration_since(press.created_at()) > SEEN_FOR {
            tracing::warn!(interaction = %press.id(), "gateway: a press made over a minute ago is a replay; dropped");
            return Handled::Ignored(Ignored::Expired);
        }
        let admitted = self
            .seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .admit(press.id(), press.created_at(), now);
        match admitted {
            Admitted::Fresh => {}
            Admitted::Duplicate => return Handled::Ignored(Ignored::Duplicate),
            Admitted::Full => {
                tracing::warn!("gateway: too many button presses within a minute; one is dropped");
                return Handled::Ignored(Ignored::Busy);
            }
        }
        let found = tokio::select! {
            found = self.authorizer.principal(&press) => Some(found),
            () = self.clock.sleep(AUTHORIZE_WAIT) => None,
        };
        let response = match found {
            Some(Ok(None)) => return Handled::Ignored(Ignored::NotOwned),
            Some(Ok(Some(principal))) => (buttons::handle(&principal, &press), Some(principal)),
            Some(Err(error)) => {
                tracing::warn!(%error, "gateway: the guild's owner or button allowlist cannot be read now");
                (Response::Refuse(Refusal::Unavailable), None)
            }
            None => {
                tracing::warn!(
                    interaction = %press.id(),
                    "gateway: the guild's owner or button allowlist took too long to read; the press is refused"
                );
                (Response::Refuse(Refusal::Unavailable), None)
            }
        };
        let (Response::Run(button), Some(principal)) = response else {
            let refusal = match response.0 {
                Response::Refuse(refusal) => refusal,
                Response::Run(_) => Refusal::Unavailable,
            };
            if let Err(error) = self.answer(&press, Answer::Text(refusal.message())).await {
                tracing::warn!(%error, interaction = %press.id(), "gateway: a refusal could not be sent");
                return Handled::Unacknowledged;
            }
            return Handled::Answered(Err(refusal));
        };
        if let Err(error) = self.answer(&press, Answer::Defer).await {
            tracing::warn!(%error, interaction = %press.id(), "gateway: Discord did not take the press; nothing was done");
            return Handled::Unacknowledged;
        }
        let outcome = self.buttons.run(&principal, &press, button).await;
        let text = outcome.map_or_else(Refusal::message, Done::message);
        if let Err(error) = self.follow_up(&press, text).await {
            tracing::warn!(%error, interaction = %press.id(), "gateway: a button's outcome could not be sent");
        }
        Handled::Answered(outcome)
    }

    /// Sends `answer` as the first answer to `press`, seen only by the member who pressed.
    async fn answer(&self, press: &Interaction, answer: Answer) -> Result<(), AnswerError> {
        let route = Route::InteractionCallback {
            interaction_id: press.id().get(),
            interaction_token: press.token(),
            with_response: false,
        };
        let (kind, content) = match answer {
            Answer::Defer => (
                InteractionResponseType::DeferredChannelMessageWithSource,
                None,
            ),
            Answer::Text(text) => (
                InteractionResponseType::ChannelMessageWithSource,
                Some(text.to_owned()),
            ),
        };
        let body = InteractionResponse {
            kind,
            data: Some(InteractionResponseData {
                allowed_mentions: Some(AllowedMentions::default()),
                content,
                flags: Some(MessageFlags::EPHEMERAL),
                ..InteractionResponseData::default()
            }),
        };
        self.post(&route, &body).await
    }

    /// Sends `text` as an ephemeral follow-up of the deferred `press`, on the interaction's
    /// webhook, which replaces the "thinking" answer.
    async fn follow_up(&self, press: &Interaction, text: &str) -> Result<(), AnswerError> {
        let route = Route::ExecuteWebhook {
            thread_id: None,
            token: press.token(),
            wait: None,
            with_components: None,
            webhook_id: press.application().get(),
        };
        let body = FollowUp {
            content: text,
            flags: MessageFlags::EPHEMERAL,
            allowed_mentions: AllowedMentions::default(),
        };
        self.post(&route, &body).await
    }

    /// POSTs `body` on `route`, on this gateway's origin, once.
    async fn post(&self, route: &Route<'_>, body: &impl Serialize) -> Result<(), AnswerError> {
        let built = twilight_http::request::Request::builder(route)
            .json(body)
            .build()
            .map_err(|_| AnswerError::Build)?;
        let bytes = built.body().ok_or(AnswerError::Build)?.to_vec();
        let path = format!("/api/v{}/{}", twilight_http::API_VERSION, built.path());
        let request = self
            .origin
            .post_json(&path, bytes)
            .map_err(|_| AnswerError::Build)?;
        let response = self.client.send(request).await?;
        let status = response.status.as_u16();
        if (200..=299).contains(&status) {
            Ok(())
        } else {
            Err(AnswerError::Status(status))
        }
    }
}

/// A first answer to a press.
#[derive(Clone, Copy, Debug)]
enum Answer {
    /// "Thinking", until a follow-up.
    Defer,
    /// This text.
    Text(&'static str),
}

/// The body of a follow-up message.
#[derive(Serialize)]
struct FollowUp<'a> {
    content: &'a str,
    flags: MessageFlags,
    allowed_mentions: AllowedMentions,
}

/// How serving a shard ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Served {
    Stopped,
    Fatal,
}

/// Closes `shard` with code 1000 and reads it until Discord answers the close or the connection
/// fails, or for [`CLOSE_WAIT`].
async fn close(shard: &mut Shard, clock: &dyn Clock) {
    shard.close(CloseFrame::NORMAL);
    let closed = async {
        while let Some(item) = shard.next().await {
            if matches!(item, Ok(Message::Close(_)) | Err(_)) {
                break;
            }
        }
    };
    tokio::select! {
        () = closed => {}
        () = clock.sleep(CLOSE_WAIT) => {}
    }
}

/// A fixed name for a read error's kind, the only part of it that is logged.
const fn read_error_kind(kind: &ReceiveMessageErrorType) -> &'static str {
    match kind {
        ReceiveMessageErrorType::Compression => "compression",
        ReceiveMessageErrorType::Deserializing { .. } => "deserializing",
        ReceiveMessageErrorType::Reconnect => "reconnect",
        _ => "other",
    }
}

/// `url` as the gateway to connect to: `wss://`, or `ws://` while `replaced`, with no
/// credentials, query or fragment.
fn gateway_url(url: &str, replaced: bool) -> Result<String, GatewayError> {
    let parsed = Url::parse(url).map_err(|_| GatewayError::Url)?;
    let scheme_ok = parsed.scheme() == "wss" || (replaced && parsed.scheme() == "ws");
    let clean = parsed.username().is_empty()
        && parsed.password().is_none()
        && parsed.query().is_none()
        && parsed.fragment().is_none()
        && parsed.host_str().is_some();
    if !(scheme_ok && clean) {
        return Err(GatewayError::Url);
    }
    // twilight appends its own `/?v=...`.
    Ok(url.trim_end_matches('/').to_owned())
}

/// Whether a press may run: the first delivery of its id, a repeat, or one too many.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Admitted {
    Fresh,
    Duplicate,
    Full,
}

/// The interaction ids admitted within [`SEEN_FOR`], with when Discord made each.
#[derive(Debug, Default)]
struct Seen {
    ids: HashMap<Id<InteractionMarker>, UtcMillis>,
}

impl Seen {
    /// Admits `id`, made at `created`, at `now`: an id is remembered for [`SEEN_FOR`] after it
    /// was made, never forgotten earlier for room; when [`SEEN_MAX`] are remembered, new ids are
    /// refused instead.
    fn admit(&mut self, id: Id<InteractionMarker>, created: UtcMillis, now: UtcMillis) -> Admitted {
        self.ids
            .retain(|_, made| now.saturating_duration_since(*made) <= SEEN_FOR);
        if self.ids.contains_key(&id) {
            return Admitted::Duplicate;
        }
        if self.ids.len() >= SEEN_MAX {
            return Admitted::Full;
        }
        self.ids.insert(id, created);
        Admitted::Fresh
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_secure_gateway_url_is_used_unless_the_origin_is_replaced() {
        assert_eq!(
            gateway_url("wss://gateway.discord.gg", false).unwrap(),
            "wss://gateway.discord.gg"
        );
        assert_eq!(
            gateway_url("ws://127.0.0.1:18090/", true).unwrap(),
            "ws://127.0.0.1:18090"
        );
        for (url, replaced) in [
            ("ws://gateway.discord.gg", false),
            ("https://gateway.discord.gg", true),
            ("wss://user:pw@gateway.discord.gg", false),
            ("wss://gateway.discord.gg/?v=10", false),
            ("not a url", true),
        ] {
            assert!(gateway_url(url, replaced).is_err(), "{url}");
        }
    }

    /// The supervisor gives a whole shutdown 10 s (`polyzing_app::shutdown::SHUTDOWN_LIMIT`):
    /// closing the shard and draining the presses must fit in it, or the drain never ends one.
    #[test]
    fn closing_and_draining_fit_the_supervisors_shutdown_limit() {
        assert!(CLOSE_WAIT + DRAIN_WAIT < Duration::from_secs(10));
    }

    #[test]
    fn a_seen_interaction_is_remembered_for_its_whole_window_whatever_comes_after() {
        let t0 = UtcMillis::from_millis(1_764_000_000_000);
        let mut seen = Seen::default();
        let first = Id::new(1);
        assert_eq!(seen.admit(first, t0, t0), Admitted::Fresh);
        assert_eq!(seen.admit(first, t0, t0), Admitted::Duplicate);
        // Many newer presses never push a fresh id out.
        for n in 2..=u64::try_from(SEEN_MAX).unwrap() {
            assert_eq!(seen.admit(Id::new(n), t0, t0), Admitted::Fresh);
        }
        assert_eq!(seen.admit(first, t0, t0), Admitted::Duplicate);
        // Full: a new id is refused, not admitted at the cost of an old one.
        assert_eq!(seen.admit(Id::new(9_999), t0, t0), Admitted::Full);
        assert_eq!(seen.admit(first, t0, t0), Admitted::Duplicate);
        // Within the window it is still remembered; past it, forgotten, and room comes back.
        let within = t0.saturating_add(SEEN_FOR);
        assert_eq!(seen.admit(first, t0, within), Admitted::Duplicate);
        let past = t0.saturating_add(SEEN_FOR + Duration::from_millis(1));
        assert_eq!(seen.admit(Id::new(9_999), past, past), Admitted::Fresh);
        assert_eq!(seen.ids.len(), 1);
    }
}
