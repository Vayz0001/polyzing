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
//! Each interaction is handled apart from the shard, so heartbeats never wait on the store or on
//! an answer ([`Gateway::handle`]): a button press is checked for age and duplicates, its
//! principal found ([`crate::authz`]), handled ([`crate::buttons`]) and answered with an
//! ephemeral message, `POST /interactions/{id}/{token}/callback`. The answer needs no bot
//! token; the interaction token is in its path, which no log, error or `Debug` shows.
//!
//! The bot token goes to the gateway's IDENTIFY and RESUME only, through twilight, whose `Debug`
//! of it is redacted; it is never logged. On stop the shard closes with code 1000 and the task
//! waits for the presses in hand. A fatal close (an invalid token, say) is logged and the task
//! idles until stop: bot posts go over HTTP and do not need the gateway.

use std::collections::{HashSet, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use futures_util::StreamExt as _;
use polyzing_core::clock::Clock;
use polyzing_core::seams::StopSignal;
use polyzing_net::http::{ClientKind, DiscordOrigin, HttpClient, HttpError};
use tokio::task::JoinSet;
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

/// How long Discord accepts an answer to an interaction with its token; an older press is not
/// acted on, as nobody could be told.
pub const INTERACTION_TTL: Duration = Duration::from_secs(15 * 60);

/// How many recent interaction ids are remembered, so a press delivered twice acts once.
pub const SEEN_INTERACTIONS: usize = 1_024;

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
    /// Answered with this outcome; the answer's own failure is logged.
    Answered(Result<Done, Refusal>),
}

/// Why an interaction was ignored.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Ignored {
    /// Not a button press: slash commands are U19's.
    NotAButton,
    /// Older than [`INTERACTION_TTL`].
    Expired,
    /// Delivered before: a replay after a resume, say.
    Duplicate,
    /// Outside a guild, or in a guild the tenant does not own.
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
        let mut wait = MIN_RECONNECT_WAIT;
        while !stop.is_stopped() {
            let connected = tokio::select! {
                () = stop.stopped() => break,
                connected = self.connect() => connected,
            };
            match connected {
                Ok(mut shard) => {
                    if self.serve(&mut shard, &stop, &mut presses).await == Served::Fatal {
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
        while presses.join_next().await.is_some() {}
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
                        let gateway = Arc::clone(self);
                        presses.spawn(async move {
                            gateway.handle(created.0).await;
                        });
                    }
                    Some(Ok(_)) => {}
                    // twilight reconnects, resuming when it can, on the next read.
                    Some(Err(error)) => tracing::warn!(%error, "gateway: a read failed"),
                    None => return Served::Fatal,
                },
            }
        }
    }

    /// Handles one interaction from the gateway and answers it unless it is ignored.
    pub async fn handle(&self, interaction: TwilightInteraction) -> Handled {
        let Some(press) = Interaction::button(interaction) else {
            return Handled::Ignored(Ignored::NotAButton);
        };
        let age = self
            .clock
            .now()
            .saturating_duration_since(press.created_at());
        if age > INTERACTION_TTL {
            return Handled::Ignored(Ignored::Expired);
        }
        if !self
            .seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .first_time(press.id())
        {
            return Handled::Ignored(Ignored::Duplicate);
        }
        let outcome = match self.authorizer.principal(&press).await {
            Ok(None) => return Handled::Ignored(Ignored::NotOwned),
            Ok(Some(principal)) => match buttons::handle(&principal, &press) {
                Response::Run(button) => self.buttons.run(&principal, &press, button).await,
                Response::Refuse(refusal) => Err(refusal),
            },
            Err(error) => {
                tracing::warn!(%error, "gateway: the guild's owner cannot be read now");
                Err(Refusal::Unavailable)
            }
        };
        let text = outcome.map_or_else(Refusal::message, Done::message);
        if let Err(error) = self.answer(&press, text).await {
            tracing::warn!(%error, interaction = %press.id(), "gateway: a button press could not be answered");
        }
        Handled::Answered(outcome)
    }

    /// Answers `press` with `text`, seen only by the member who pressed.
    async fn answer(&self, press: &Interaction, text: &str) -> Result<(), AnswerError> {
        let route = Route::InteractionCallback {
            interaction_id: press.id().get(),
            interaction_token: press.token(),
            with_response: false,
        };
        let body = InteractionResponse {
            kind: InteractionResponseType::ChannelMessageWithSource,
            data: Some(InteractionResponseData {
                allowed_mentions: Some(AllowedMentions::default()),
                content: Some(text.to_owned()),
                flags: Some(MessageFlags::EPHEMERAL),
                ..InteractionResponseData::default()
            }),
        };
        let built = twilight_http::request::Request::builder(&route)
            .json(&body)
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

/// The ids of the latest interactions, oldest first, at most [`SEEN_INTERACTIONS`].
#[derive(Debug, Default)]
struct Seen {
    order: VecDeque<Id<InteractionMarker>>,
    ids: HashSet<Id<InteractionMarker>>,
}

impl Seen {
    /// Remembers `id`; `false` when it was remembered already.
    fn first_time(&mut self, id: Id<InteractionMarker>) -> bool {
        if !self.ids.insert(id) {
            return false;
        }
        self.order.push_back(id);
        if self.order.len() > SEEN_INTERACTIONS
            && let Some(oldest) = self.order.pop_front()
        {
            self.ids.remove(&oldest);
        }
        true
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

    #[test]
    fn a_seen_interaction_is_remembered_until_enough_newer_ones_arrive() {
        let mut seen = Seen::default();
        let first = Id::new(1);
        assert!(seen.first_time(first));
        assert!(!seen.first_time(first));
        for n in 2..=u64::try_from(SEEN_INTERACTIONS).unwrap() {
            assert!(seen.first_time(Id::new(n)));
        }
        assert!(!seen.first_time(first), "still within the window");
        assert!(seen.first_time(Id::new(5_000)));
        assert!(seen.first_time(first), "pushed out by a newer one");
        assert_eq!(seen.order.len(), SEEN_INTERACTIONS);
    }
}
