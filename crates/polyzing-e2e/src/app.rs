//! An app started in-process through `run_with` on a temp dir, with the fakes reachable through
//! the admin settings, and helpers to drive it over HTTP.
//!
//! [`InProcess`] runs `run_with` on a clock the test chooses and stops it on request.
//! [`Client`] speaks to any running instance, in-process or a child process, the way a browser
//! and a connector app do: setup with the token from the file, login with the session cookie
//! and the CSRF token a page carries, and API calls with a session or an API key.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use polyzing_app::config::{Config, ConfigError, Env};
use polyzing_app::run::{Deps, RunError, run_with};
use polyzing_app::start::StartError;
use polyzing_core::clock::Clock;
use polyzing_core::seams::{StopTrigger, stop_signal};
use polyzing_engine::engine::EngineStats;
use polyzing_sources::chain::pipeline::ChainStats;
use polyzing_web::openapi;
pub use polyzing_web::openapi::Operation;
pub use reqwest::Method;
use reqwest::header::{CONTENT_TYPE, COOKIE, HeaderMap, LOCATION, ORIGIN, SET_COOKIE};
use serde_json::Value;
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// Every request's limit.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// The session cookie's name (A §9).
const SESSION_COOKIE: &str = "__Host-pz_session";

/// The header the CSRF token travels in.
const CSRF_HEADER: &str = "x-csrf-token";

/// What the harness itself failed on, outside the app's answers.
#[derive(Debug, thiserror::Error)]
pub enum HarnessError {
    /// The configuration was refused.
    #[error(transparent)]
    Config(#[from] ConfigError),
    /// The app did not start.
    #[error(transparent)]
    Start(#[from] StartError),
    /// A request failed below HTTP.
    #[error(transparent)]
    Http(#[from] reqwest::Error),
    /// TLS could not be set up for the client.
    #[error("TLS: {0}")]
    Tls(String),
    /// The app answered something the harness cannot use.
    #[error("unexpected answer: {0}")]
    Unexpected(String),
    /// The app's task panicked.
    #[error("the app's task panicked")]
    Panicked,
}

/// An app run through `run_with` in this process.
#[derive(Debug)]
pub struct InProcess {
    addr: SocketAddr,
    stop: StopTrigger,
    task: JoinHandle<Result<(), RunError>>,
    chain_stats: Option<watch::Receiver<ChainStats>>,
    engine_stats: watch::Receiver<EngineStats>,
}

impl InProcess {
    /// Starts the app configured by `pairs` on `clock` and returns once it listens.
    ///
    /// # Errors
    ///
    /// [`HarnessError`] when the configuration is refused or the app does not start.
    pub async fn start<I, K, V>(pairs: I, clock: Arc<dyn Clock>) -> Result<Self, HarnessError>
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        let cfg = Config::from_env(&Env::from_pairs(pairs))?;
        let (stop, shutdown) = stop_signal();
        let app = run_with(cfg, Deps { clock, shutdown }).await?;
        let addr = app.local_addr();
        let chain_stats = app.chain_stats();
        let engine_stats = app.engine_stats();
        let task = tokio::spawn(app.wait());
        Ok(Self {
            addr,
            stop,
            task,
            chain_stats,
            engine_stats,
        })
    }

    /// The address the web server listens on.
    #[must_use]
    pub const fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// The chain task's counters (`RunningApp::chain_stats`): `None` when the app runs no
    /// sources component.
    #[must_use]
    pub fn chain_stats(&self) -> Option<watch::Receiver<ChainStats>> {
        self.chain_stats.clone()
    }

    /// The engine's progress on the facts lane (`RunningApp::engine_stats`).
    #[must_use]
    pub fn engine_stats(&self) -> watch::Receiver<EngineStats> {
        self.engine_stats.clone()
    }

    /// Asks the app to shut down and waits for it.
    ///
    /// # Errors
    ///
    /// The app's [`RunError`], or [`HarnessError::Panicked`] inside `Ok`'s place when its task
    /// panicked.
    pub async fn stop(self) -> Result<Result<(), RunError>, HarnessError> {
        self.stop.stop();
        self.task.await.map_err(|_| HarnessError::Panicked)
    }
}

/// Every operation `docs/openapi.yaml` documents, in document order.
///
/// # Errors
///
/// [`HarnessError::Unexpected`] when the document's `paths` cannot be read.
pub fn operations() -> Result<Vec<Operation<'static>>, HarnessError> {
    openapi::operations(openapi::SPEC).map_err(|error| HarnessError::Unexpected(error.to_string()))
}

/// Which credential a request carries.
#[derive(Clone, Copy, Debug)]
pub enum Auth<'a> {
    /// None.
    Anonymous,
    /// The Owner's session, with its CSRF token on every request that is not a GET.
    Session(&'a Session),
    /// An API key, as `Authorization: Bearer`.
    Key(&'a str),
}

/// The Owner's browser after login: its session cookie and the CSRF token its pages carry.
#[derive(Clone, Debug)]
pub struct Session {
    cookie: String,
    csrf: String,
}

/// An answer, read whole.
#[derive(Clone, Debug)]
pub struct Reply {
    /// The status code.
    pub status: u16,
    /// The headers.
    pub headers: HeaderMap,
    /// The body.
    pub body: Vec<u8>,
}

impl Reply {
    /// The body as JSON, `Null` when it is not JSON.
    #[must_use]
    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }

    /// The body as text, invalid UTF-8 replaced.
    #[must_use]
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// An answer whose body is left unread, holding its connection open.
#[derive(Debug)]
pub struct Opened {
    /// The status code.
    pub status: u16,
    _response: reqwest::Response,
}

/// An HTTP client of one instance.
#[derive(Clone, Debug)]
pub struct Client {
    http: reqwest::Client,
    origin: String,
}

impl Client {
    /// A client of the instance at `addr`, over plain http on loopback; it follows no redirect.
    ///
    /// # Errors
    ///
    /// [`HarnessError`] when the client cannot be built.
    pub fn new(addr: SocketAddr) -> Result<Self, HarnessError> {
        polyzing_net::tls::ensure_provider()
            .map_err(|error| HarnessError::Tls(error.to_string()))?;
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .no_proxy()
            .timeout(REQUEST_TIMEOUT)
            .build()?;
        Ok(Self {
            http,
            origin: format!("http://{addr}"),
        })
    }

    /// `http://<address>`, which is also the `Origin` the client's form posts carry.
    #[must_use]
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// Sends `method path` with `auth` and, when given, `body` as JSON.
    ///
    /// # Errors
    ///
    /// [`HarnessError::Http`] when no answer came.
    pub async fn send(
        &self,
        method: Method,
        path: &str,
        auth: Auth<'_>,
        body: Option<&Value>,
    ) -> Result<Reply, HarnessError> {
        let mut request = self
            .http
            .request(method.clone(), format!("{}{path}", self.origin));
        match auth {
            Auth::Anonymous => {}
            Auth::Session(session) => {
                request = request
                    .header(COOKIE, &session.cookie)
                    .header(ORIGIN, &self.origin);
                if method != Method::GET && method != Method::HEAD {
                    request = request.header(CSRF_HEADER, &session.csrf);
                }
            }
            Auth::Key(key) => request = request.bearer_auth(key),
        }
        if let Some(body) = body {
            request = request.json(body);
        }
        read(request.send().await?).await
    }

    /// Sends `GET path` with `auth` and keeps the answer's body unread, as a stream client
    /// does; the connection stays open while the [`Opened`] lives.
    ///
    /// # Errors
    ///
    /// [`HarnessError::Http`] when no answer came.
    pub async fn open(&self, path: &str, auth: Auth<'_>) -> Result<Opened, HarnessError> {
        let mut request = self.http.get(format!("{}{path}", self.origin));
        match auth {
            Auth::Anonymous => {}
            Auth::Session(session) => request = request.header(COOKIE, &session.cookie),
            Auth::Key(key) => request = request.bearer_auth(key),
        }
        let response = request.send().await?;
        Ok(Opened {
            status: response.status().as_u16(),
            _response: response,
        })
    }

    /// Posts `fields` as a form from the instance's own origin, as its pages do.
    async fn post_form(&self, path: &str, fields: &[(&str, &str)]) -> Result<Reply, HarnessError> {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(fields)
            .finish();
        let response = self
            .http
            .post(format!("{}{path}", self.origin))
            .header(ORIGIN, &self.origin)
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(body)
            .send()
            .await?;
        read(response).await
    }

    /// First-boot setup: `POST /setup` with `token` and `password`.
    ///
    /// # Errors
    ///
    /// [`HarnessError::Unexpected`] unless setup redirects to the login page.
    pub async fn setup(&self, token: &str, password: &str) -> Result<(), HarnessError> {
        let reply = self
            .post_form(
                "/setup",
                &[
                    ("token", token),
                    ("password", password),
                    ("password_confirm", password),
                ],
            )
            .await?;
        redirected_to(&reply, "/login")
    }

    /// Logs in as the Owner and reads the CSRF token from the rules page.
    ///
    /// # Errors
    ///
    /// [`HarnessError::Unexpected`] when login is refused or no token is found.
    pub async fn login(&self, password: &str) -> Result<Session, HarnessError> {
        let reply = self.post_form("/login", &[("password", password)]).await?;
        redirected_to(&reply, "/")?;
        let cookie = reply
            .headers
            .get_all(SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .filter_map(|value| value.split(';').next())
            .find(|pair| pair.starts_with(SESSION_COOKIE))
            .ok_or_else(|| HarnessError::Unexpected("login set no session cookie".to_owned()))?
            .to_owned();
        let page = self
            .http
            .get(format!("{}/rules", self.origin))
            .header(COOKIE, &cookie)
            .send()
            .await?;
        let page = read(page).await?.text();
        let csrf = csrf_token(&page).ok_or_else(|| {
            HarnessError::Unexpected("the rules page has no CSRF token".to_owned())
        })?;
        Ok(Session { cookie, csrf })
    }
}

/// The token in a page's `hx-headers='{"X-CSRF-Token": "..."}'`.
fn csrf_token(page: &str) -> Option<String> {
    const MARK: &str = "\"X-CSRF-Token\": \"";
    let start = page.find(MARK)? + MARK.len();
    let len = page.get(start..)?.find('"')?;
    page.get(start..start + len).map(ToOwned::to_owned)
}

/// `Ok` when `reply` is a 303 to `location`.
fn redirected_to(reply: &Reply, location: &str) -> Result<(), HarnessError> {
    let to = reply
        .headers
        .get(LOCATION)
        .and_then(|value| value.to_str().ok());
    if reply.status == 303 && to == Some(location) {
        Ok(())
    } else {
        Err(HarnessError::Unexpected(format!(
            "expected 303 to {location}, got {} to {to:?}: {}",
            reply.status,
            reply.text()
        )))
    }
}

async fn read(response: reqwest::Response) -> Result<Reply, HarnessError> {
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let body = response.bytes().await?.to_vec();
    Ok(Reply {
        status,
        headers,
        body,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_csrf_token_is_read_from_the_page_header_attribute() {
        let page = r#"<div hx-headers='{"X-CSRF-Token": "abc_DEF-123"}'>"#;
        assert_eq!(csrf_token(page).as_deref(), Some("abc_DEF-123"));
        assert_eq!(csrf_token("<div>"), None);
        assert_eq!(csrf_token(r#"{"X-CSRF-Token": "unterminated"#), None);
    }
}
