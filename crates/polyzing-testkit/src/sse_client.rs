//! An SSE client over plain HTTP/1.1 on `tokio::net::TcpStream` (no TLS, so the testkit stays
//! core-only).
//!
//! [`SseClient::connect`] sends one GET and reads the response head; [`SseClient::next_frame`]
//! then reads one frame (the lines up to a blank line) at a time, comment-only frames included so
//! a test sees keepalives. A test stops calling it to play a slow client, drops the client to
//! disconnect, and reconnects with [`SseClient::last_event_id`] as `Last-Event-ID`. Every socket
//! wait is bounded by [`IO_TIMEOUT`] of real time, and `next_frame` is cancel-safe, so a test may
//! wrap it in a shorter timeout and call it again.

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpSocket, TcpStream};
use tokio::time::timeout;

/// The longest any one socket operation waits.
pub const IO_TIMEOUT: Duration = Duration::from_secs(10);

/// The largest response head read.
const MAX_HEAD: usize = 64 * 1024;

/// The longest line of the stream read.
const MAX_LINE: usize = 64 * 1024;

/// The largest frame read: its data and comment lines together.
const MAX_FRAME: usize = 1024 * 1024;

/// The longest chunk-size or trailer line read.
const MAX_CONTROL_LINE: usize = 1024;

/// The largest body [`SseClient::body_text`] reads.
const MAX_BODY_TEXT: usize = 1024 * 1024;

/// Why the client failed.
#[derive(Debug, thiserror::Error)]
pub enum SseError {
    /// The socket failed.
    #[error("sse client I/O failed: {0}")]
    Io(#[from] io::Error),
    /// A socket operation took longer than [`IO_TIMEOUT`].
    #[error("no progress within {IO_TIMEOUT:?}")]
    TimedOut,
    /// The request path or a header holds a character that would break the request.
    #[error("the request path or a header holds CR, LF or a space where it may not")]
    BadRequest,
    /// The response is not HTTP/1.1 this client reads, or it ended early.
    #[error("malformed response: {0}")]
    Malformed(&'static str),
}

/// One frame: its fields as the SSE format defines them, and its comment lines.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SseFrame {
    /// The `event:` field, when present.
    pub event: Option<String>,
    /// The `id:` field, when present.
    pub id: Option<String>,
    /// The `data:` lines joined by `\\n`, when there were any.
    pub data: Option<String>,
    /// The comment lines (`: text`), without the colon and one leading space.
    pub comments: Vec<String>,
}

/// How the response body is delimited.
#[derive(Debug)]
enum Framing {
    /// `Transfer-Encoding: chunked`.
    Chunked(Chunk),
    /// `Content-Length`: this many bytes are left.
    Length(u64),
    /// Until the server closes the connection.
    Close,
}

/// Where a chunked body's decoder is.
#[derive(Debug)]
enum Chunk {
    /// Expecting a size line.
    Size,
    /// Inside a chunk with this many bytes left.
    Data(u64),
    /// Expecting the CRLF after a chunk's data.
    DataEnd,
    /// After the last chunk, reading trailer lines up to the blank one.
    Trailer,
    /// The body ended.
    Done,
}

/// A response to one GET, read frame by frame.
#[derive(Debug)]
pub struct SseClient {
    stream: TcpStream,
    status: u16,
    /// Header names in lowercase, with their values.
    headers: Vec<(String, String)>,
    framing: Framing,
    /// Bytes read from the socket and not decoded yet.
    raw: Vec<u8>,
    /// Decoded body bytes not parsed into frames yet.
    body: Vec<u8>,
    /// The server closed the connection.
    eof: bool,
    /// The frame being parsed, whether it has any line yet, and the bytes of its lines.
    frame: SseFrame,
    started: bool,
    frame_size: usize,
    last_event_id: Option<String>,
}

impl SseClient {
    /// Connects to `addr`, sends `GET path` with `headers` (plus Host, Accept and
    /// `Connection: close`) and reads the response head.
    ///
    /// # Errors
    ///
    /// [`SseError::BadRequest`] for a path or header that would break the request, and any
    /// socket, timeout or parse failure.
    pub async fn connect(
        addr: SocketAddr,
        path: &str,
        headers: &[(&str, &str)],
    ) -> Result<Self, SseError> {
        Self::connect_on(TcpSocket::new_v4()?, addr, path, headers).await
    }

    /// [`SseClient::connect`] with the socket's receive buffer set to `bytes`, so a client that
    /// stops reading stalls the server after little data.
    ///
    /// # Errors
    ///
    /// As [`SseClient::connect`], and the socket error when the size cannot be set.
    pub async fn connect_with_recv_buffer(
        addr: SocketAddr,
        path: &str,
        headers: &[(&str, &str)],
        bytes: u32,
    ) -> Result<Self, SseError> {
        let socket = TcpSocket::new_v4()?;
        socket.set_recv_buffer_size(bytes)?;
        Self::connect_on(socket, addr, path, headers).await
    }

    async fn connect_on(
        socket: TcpSocket,
        addr: SocketAddr,
        path: &str,
        headers: &[(&str, &str)],
    ) -> Result<Self, SseError> {
        let breaks = |text: &str| text.contains(['\r', '\n']);
        if breaks(path) || path.contains(' ') {
            return Err(SseError::BadRequest);
        }
        let mut request = format!(
            "GET {path} HTTP/1.1\r\nHost: {addr}\r\nAccept: text/event-stream\r\nConnection: close\r\n"
        );
        for (name, value) in headers {
            if breaks(name) || breaks(value) || name.contains([' ', ':']) {
                return Err(SseError::BadRequest);
            }
            request.push_str(&format!("{name}: {value}\r\n"));
        }
        request.push_str("\r\n");
        let mut stream = within(socket.connect(addr)).await??;
        within(stream.write_all(request.as_bytes())).await??;
        let mut client = Self {
            stream,
            status: 0,
            headers: Vec::new(),
            framing: Framing::Close,
            raw: Vec::new(),
            body: Vec::new(),
            eof: false,
            frame: SseFrame::default(),
            started: false,
            frame_size: 0,
            last_event_id: None,
        };
        client.read_head().await?;
        Ok(client)
    }

    /// The response status.
    #[must_use]
    pub const fn status(&self) -> u16 {
        self.status
    }

    /// The first value of the header `name`, in any case.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(seen, _)| seen.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    /// The id of the latest frame that had one: what an `EventSource` sends as
    /// `Last-Event-ID` when it reconnects.
    #[must_use]
    pub fn last_event_id(&self) -> Option<&str> {
        self.last_event_id.as_deref()
    }

    /// The next frame, or `None` once the response has ended. Cancel-safe.
    ///
    /// # Errors
    ///
    /// [`SseError::Malformed`] when the connection closes before the body ended (the server
    /// aborted it), and any socket or timeout failure.
    pub async fn next_frame(&mut self) -> Result<Option<SseFrame>, SseError> {
        loop {
            self.decode()?;
            if let Some(frame) = self.take_frame()? {
                return Ok(Some(frame));
            }
            if self.body_done() {
                return Ok(None);
            }
            if self.eof {
                return Err(SseError::Malformed(
                    "the connection closed before the body ended",
                ));
            }
            self.read_more().await?;
        }
    }

    /// The rest of the body as text, for a response that is not a stream, such as a problem.
    ///
    /// # Errors
    ///
    /// As [`SseClient::next_frame`], and [`SseError::Malformed`] for a body that is not UTF-8.
    pub async fn body_text(mut self) -> Result<String, SseError> {
        loop {
            self.decode()?;
            if self.body.len() > MAX_BODY_TEXT {
                return Err(SseError::Malformed("a body is larger than 1 MiB"));
            }
            if self.body_done() {
                break;
            }
            if self.eof {
                return Err(SseError::Malformed(
                    "the connection closed before the body ended",
                ));
            }
            self.read_more().await?;
        }
        String::from_utf8(self.body).map_err(|_| SseError::Malformed("the body is not UTF-8"))
    }

    /// Reads more bytes into `raw`, or marks the end of the connection. Cancel-safe: `read`
    /// takes nothing from the socket unless it completes.
    async fn read_more(&mut self) -> Result<(), SseError> {
        let mut buffer = [0_u8; 8192];
        let read = within(self.stream.read(&mut buffer)).await??;
        self.raw
            .extend_from_slice(buffer.get(..read).unwrap_or_default());
        if read == 0 {
            self.eof = true;
        }
        Ok(())
    }

    async fn read_head(&mut self) -> Result<(), SseError> {
        let end = loop {
            if let Some(at) = find(&self.raw, b"\r\n\r\n") {
                break at;
            }
            if self.raw.len() > MAX_HEAD {
                return Err(SseError::Malformed("the response head is too long"));
            }
            if self.eof {
                return Err(SseError::Malformed(
                    "the connection closed in the response head",
                ));
            }
            self.read_more().await?;
        };
        let head: Vec<u8> = self.raw.drain(..end + 4).collect();
        let head = String::from_utf8(head)
            .map_err(|_| SseError::Malformed("the response head is not UTF-8"))?;
        let mut lines = head.split("\r\n");
        let status_line = lines.next().unwrap_or_default();
        let mut parts = status_line.splitn(3, ' ');
        if !parts
            .next()
            .is_some_and(|version| version.starts_with("HTTP/1."))
        {
            return Err(SseError::Malformed("not an HTTP/1 status line"));
        }
        self.status = parts
            .next()
            .and_then(|code| code.parse().ok())
            .ok_or(SseError::Malformed("no status code"))?;
        for line in lines.filter(|line| !line.is_empty()) {
            let (name, value) = line
                .split_once(':')
                .ok_or(SseError::Malformed("a header line without a colon"))?;
            self.headers
                .push((name.trim().to_ascii_lowercase(), value.trim().to_owned()));
        }
        let chunked = self
            .header("transfer-encoding")
            .is_some_and(|value| value.to_ascii_lowercase().contains("chunked"));
        let length = self
            .header("content-length")
            .map(|value| value.parse::<u64>())
            .transpose()
            .map_err(|_| SseError::Malformed("Content-Length is not a number"))?;
        self.framing = match (chunked, length) {
            (true, _) => Framing::Chunked(Chunk::Size),
            (false, Some(length)) => Framing::Length(length),
            (false, None) => Framing::Close,
        };
        Ok(())
    }

    /// Whether the whole body has been decoded.
    const fn body_done(&self) -> bool {
        match &self.framing {
            Framing::Chunked(Chunk::Done) | Framing::Length(0) => true,
            Framing::Close => self.eof,
            Framing::Chunked(_) | Framing::Length(_) => false,
        }
    }

    /// Moves what `raw` holds of the body into `body`.
    fn decode(&mut self) -> Result<(), SseError> {
        loop {
            let raw = &mut self.raw;
            match &mut self.framing {
                Framing::Close => {
                    self.body.append(raw);
                    return Ok(());
                }
                Framing::Length(left) => {
                    let take = take_up_to(raw.len(), *left);
                    self.body.extend(raw.drain(..take));
                    *left = left.saturating_sub(u64::try_from(take).unwrap_or(u64::MAX));
                    return Ok(());
                }
                Framing::Chunked(state) => match state {
                    Chunk::Size => {
                        let Some(at) = control_line(raw)? else {
                            return Ok(());
                        };
                        let line: Vec<u8> = raw.drain(..at + 2).take(at).collect();
                        let digits = String::from_utf8_lossy(&line);
                        let digits = digits.split(';').next().unwrap_or_default().trim();
                        let size = u64::from_str_radix(digits, 16)
                            .map_err(|_| SseError::Malformed("a chunk size is not hex"))?;
                        *state = if size == 0 {
                            Chunk::Trailer
                        } else {
                            Chunk::Data(size)
                        };
                    }
                    Chunk::Data(left) => {
                        if raw.is_empty() {
                            return Ok(());
                        }
                        let take = take_up_to(raw.len(), *left);
                        self.body.extend(raw.drain(..take));
                        *left = left.saturating_sub(u64::try_from(take).unwrap_or(u64::MAX));
                        if *left == 0 {
                            *state = Chunk::DataEnd;
                        }
                    }
                    Chunk::DataEnd => {
                        if raw.len() < 2 {
                            return Ok(());
                        }
                        if raw.drain(..2).as_slice() != b"\r\n" {
                            return Err(SseError::Malformed("a chunk does not end in CRLF"));
                        }
                        *state = Chunk::Size;
                    }
                    Chunk::Trailer => {
                        let Some(at) = control_line(raw)? else {
                            return Ok(());
                        };
                        raw.drain(..at + 2);
                        if at == 0 {
                            *state = Chunk::Done;
                        }
                    }
                    Chunk::Done => return Ok(()),
                },
            }
        }
    }

    /// Parses lines out of `body` until a frame ends.
    fn take_frame(&mut self) -> Result<Option<SseFrame>, SseError> {
        while let Some(line) = self.take_line()? {
            if line.is_empty() {
                if !std::mem::take(&mut self.started) {
                    continue;
                }
                self.frame_size = 0;
                let mut frame = std::mem::take(&mut self.frame);
                if let Some(data) = frame.data.as_mut() {
                    data.pop();
                }
                if frame.id.is_some() {
                    self.last_event_id.clone_from(&frame.id);
                }
                return Ok(Some(frame));
            }
            self.started = true;
            self.frame_size += line.len();
            if self.frame_size > MAX_FRAME {
                return Err(SseError::Malformed("a frame is larger than 1 MiB"));
            }
            if let Some(comment) = line.strip_prefix(':') {
                let comment = comment.strip_prefix(' ').unwrap_or(comment);
                self.frame.comments.push(comment.to_owned());
                continue;
            }
            let (name, value) = line.split_once(':').unwrap_or((line.as_str(), ""));
            let value = value.strip_prefix(' ').unwrap_or(value);
            match name {
                "event" => self.frame.event = Some(value.to_owned()),
                "data" => {
                    let data = self.frame.data.get_or_insert_with(String::new);
                    data.push_str(value);
                    data.push('\n');
                }
                "id" if !value.contains('\0') => self.frame.id = Some(value.to_owned()),
                _ => {}
            }
        }
        Ok(None)
    }

    /// One line of `body` without its ending (LF, CRLF or CR), once the line is complete.
    fn take_line(&mut self) -> Result<Option<String>, SseError> {
        let Some(at) = self
            .body
            .iter()
            .position(|byte| *byte == b'\n' || *byte == b'\r')
        else {
            return if self.body.len() > MAX_LINE {
                Err(SseError::Malformed("a line is larger than 64 KiB"))
            } else {
                Ok(None)
            };
        };
        if at > MAX_LINE {
            return Err(SseError::Malformed("a line is larger than 64 KiB"));
        }
        let ending = match (self.body.get(at), self.body.get(at + 1)) {
            (Some(b'\r'), Some(b'\n')) => 2,
            // A CR at the end of what has arrived may be the first half of a CRLF.
            (Some(b'\r'), None) if !self.body_done() => return Ok(None),
            _ => 1,
        };
        let line: Vec<u8> = self.body.drain(..at + ending).take(at).collect();
        Ok(Some(String::from_utf8_lossy(&line).into_owned()))
    }
}

/// Where the CRLF of the chunk-size or trailer line at the start of `raw` is, once it has
/// arrived.
fn control_line(raw: &[u8]) -> Result<Option<usize>, SseError> {
    match find(raw, b"\r\n") {
        Some(at) if at <= MAX_CONTROL_LINE => Ok(Some(at)),
        None if raw.len() <= MAX_CONTROL_LINE => Ok(None),
        _ => Err(SseError::Malformed(
            "a chunk-size or trailer line is larger than 1 KiB",
        )),
    }
}

/// `operation`, failing with [`SseError::TimedOut`] after [`IO_TIMEOUT`].
async fn within<T>(operation: impl Future<Output = T>) -> Result<T, SseError> {
    timeout(IO_TIMEOUT, operation)
        .await
        .map_err(|_| SseError::TimedOut)
}

/// Where `needle` first occurs in `haystack`.
fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// The bytes to take of `available` when `left` remain in the current piece.
fn take_up_to(available: usize, left: u64) -> usize {
    usize::try_from(left).map_or(available, |left| left.min(available))
}

#[cfg(test)]
mod tests {
    use axum::Router;
    use axum::http::header::CONTENT_TYPE;
    use axum::response::IntoResponse;
    use axum::routing::get;

    use super::*;
    use crate::loopback::spawn_loopback_http;

    const STREAM: &str = "id: 1\nevent: one\ndata: a\ndata: b\n\n: keepalive\nid: 2\n\r\n\
                          data: crlf\r\n\r\ndata: cr\r\rretry: 5\nunknown\ndata\n\n";

    async fn serve(body: &'static str) -> Router {
        Router::new().route(
            "/s",
            get(move || async move { ([(CONTENT_TYPE, "text/event-stream")], body).into_response() }),
        )
    }

    #[tokio::test]
    async fn frames_follow_the_sse_format() {
        let server = spawn_loopback_http(serve(STREAM).await).await.unwrap();
        let mut client = SseClient::connect(server.addr(), "/s", &[("Last-Event-ID", "0")])
            .await
            .unwrap();
        assert_eq!(client.status(), 200);
        assert_eq!(client.header("Content-Type"), Some("text/event-stream"));
        let mut frames = Vec::new();
        while let Some(frame) = client.next_frame().await.unwrap() {
            frames.push(frame);
        }
        assert_eq!(
            frames,
            [
                SseFrame {
                    event: Some("one".to_owned()),
                    id: Some("1".to_owned()),
                    data: Some("a\nb".to_owned()),
                    comments: vec![],
                },
                SseFrame {
                    id: Some("2".to_owned()),
                    comments: vec!["keepalive".to_owned()],
                    ..SseFrame::default()
                },
                SseFrame {
                    data: Some("crlf".to_owned()),
                    ..SseFrame::default()
                },
                SseFrame {
                    data: Some("cr".to_owned()),
                    ..SseFrame::default()
                },
                SseFrame {
                    data: Some(String::new()),
                    ..SseFrame::default()
                },
            ]
        );
        assert_eq!(client.last_event_id(), Some("2"));
    }

    #[tokio::test]
    async fn an_error_answer_reads_as_text() {
        let router = Router::new().route(
            "/s",
            get(|| async { (axum::http::StatusCode::FORBIDDEN, "no").into_response() }),
        );
        let server = spawn_loopback_http(router).await.unwrap();
        let client = SseClient::connect(server.addr(), "/s", &[]).await.unwrap();
        assert_eq!(client.status(), 403);
        assert_eq!(client.body_text().await.unwrap(), "no");
    }

    /// Serves `response` raw to the first connection on a loopback port, then closes it.
    async fn raw(response: Vec<u8>) -> SocketAddr {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0_u8; 1024];
            let _ = stream.read(&mut request).await;
            let _ = stream.write_all(&response).await;
        });
        addr
    }

    const CHUNKED_HEAD: &[u8] = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";

    fn chunked(body: &[u8]) -> Vec<u8> {
        let mut response = CHUNKED_HEAD.to_vec();
        response.extend_from_slice(format!("{:x}\r\n", body.len()).as_bytes());
        response.extend_from_slice(body);
        response.extend_from_slice(b"\r\n0\r\n\r\n");
        response
    }

    fn too_large(error: Result<impl std::fmt::Debug, SseError>) -> bool {
        matches!(error, Err(SseError::Malformed(message)) if message.contains("larger than"))
    }

    #[tokio::test]
    async fn a_server_cannot_grow_the_client_without_bound() {
        // Review round 1, item 8: a line, a frame, a chunk-size line and an error body each
        // have a cap.
        let endless_line = [b"data: ".as_slice(), &vec![b'a'; MAX_LINE + 1]].concat();
        let addr = raw(chunked(&endless_line)).await;
        let mut client = SseClient::connect(addr, "/", &[]).await.unwrap();
        assert!(too_large(client.next_frame().await));

        let line = [b"data: ".as_slice(), &vec![b'a'; 1000], b"\n"].concat();
        let huge_frame = line.repeat(MAX_FRAME / 1000 + 1);
        let addr = raw(chunked(&huge_frame)).await;
        let mut client = SseClient::connect(addr, "/", &[]).await.unwrap();
        assert!(too_large(client.next_frame().await));

        let endless_size = [CHUNKED_HEAD, &vec![b'f'; MAX_CONTROL_LINE + 1]].concat();
        let addr = raw(endless_size).await;
        let mut client = SseClient::connect(addr, "/", &[]).await.unwrap();
        assert!(too_large(client.next_frame().await));

        let big_error = [
            b"HTTP/1.1 500 Internal Server Error\r\nConnection: close\r\n\r\n".as_slice(),
            &vec![b'x'; MAX_BODY_TEXT + 1],
        ]
        .concat();
        let addr = raw(big_error).await;
        let client = SseClient::connect(addr, "/", &[]).await.unwrap();
        assert!(too_large(client.body_text().await));
    }

    #[tokio::test]
    async fn requests_that_would_break_are_refused() {
        let addr = SocketAddr::from(([127, 0, 0, 1], 9));
        for (path, headers) in [
            ("/a b", &[][..]),
            ("/a\r\n", &[][..]),
            ("/a", &[("X-A", "b\r\nX-B: c")][..]),
            ("/a", &[("X A", "b")][..]),
        ] {
            assert!(matches!(
                SseClient::connect(addr, path, headers).await,
                Err(SseError::BadRequest)
            ));
        }
    }
}
