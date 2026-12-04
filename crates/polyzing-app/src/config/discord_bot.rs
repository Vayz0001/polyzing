//! The Discord bot: `POLYZING_DISCORD_TOKEN_FILE`, the bot token, read from the file (A §7.4,
//! milestone 2). The gateway (U19a) uses the same section.
//!
//! The variable names a file holding the bot token, such as a Compose secret mounted at
//! `/run/secrets/discord_token`; the token itself never goes in the environment. Unset or blank,
//! there is no bot: the bot page shows the setup steps and `discord_bot_channel` destinations are
//! not offered. The file is read once, at startup: a regular file (symlinks followed, as Docker
//! secrets are mounted through them) of at most [`MAX_TOKEN_FILE_BYTES`], holding one token, a
//! trailing newline allowed. Its mode is not checked, as Docker secrets are often world-readable
//! inside the container. The token is never logged, echoed in an error, shown by `Debug` or by
//! `polyzing config check`, which prints the file's path only.
//!
//! Frozen by U00b3: the names, and the signatures of `from_env` and `redacted`.

use std::io::Read as _;
use std::path::PathBuf;

use polyzing_discord::sender::BotToken;
use secrecy::zeroize::Zeroizing;

use super::{ConfigError, ConfigLine, Env};

/// Whether this section is built: it is parsed only while true.
pub const BUILT: bool = true;

/// The variable naming the bot token's file.
pub const TOKEN_FILE: &str = "POLYZING_DISCORD_TOKEN_FILE";

/// A token file is never longer than this: a token is about 72 characters.
pub const MAX_TOKEN_FILE_BYTES: usize = 4096;

/// The Discord bot. `Debug` shows the file's path and the bot's application id, never the token.
#[derive(Clone, Debug, Default)]
pub struct DiscordBotConfig {
    /// The bot token and the file it was read from; `None` without a bot.
    pub token: Option<BotTokenFile>,
}

/// The bot token and where it came from.
#[derive(Clone, Debug)]
pub struct BotTokenFile {
    /// The file `POLYZING_DISCORD_TOKEN_FILE` names.
    pub path: PathBuf,
    /// The token it holds.
    pub token: BotToken,
}

impl DiscordBotConfig {
    /// Parses the section from `env`.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] naming the first invalid variable.
    pub fn from_env(env: &Env) -> Result<Self, ConfigError> {
        let path = env.get(TOKEN_FILE).unwrap_or_default().trim();
        if path.is_empty() {
            return Ok(Self::default());
        }
        let path = PathBuf::from(path);
        let token = read_token(&path)?;
        Ok(Self {
            token: Some(BotTokenFile { path, token }),
        })
    }

    /// The section's variables for `polyzing config check`, secrets redacted: the token file's
    /// path, never the token, and empty when unset.
    #[must_use]
    pub fn redacted(&self) -> Vec<ConfigLine> {
        vec![ConfigLine {
            variable: TOKEN_FILE,
            value: self
                .token
                .as_ref()
                .map(|file| file.path.display().to_string())
                .unwrap_or_default(),
        }]
    }
}

/// The token in the file at `path`. Blocking: config is read once at startup.
fn read_token(path: &std::path::Path) -> Result<BotToken, ConfigError> {
    let unreadable = |source| ConfigError::Unreadable {
        variable: TOKEN_FILE,
        source,
    };
    let invalid = |reason: String| ConfigError::Invalid {
        variable: TOKEN_FILE,
        reason,
    };
    // Checked before the open, which would block on a FIFO.
    if !std::fs::metadata(path).map_err(unreadable)?.is_file() {
        return Err(invalid("not a regular file".to_owned()));
    }
    // Sized for the longest read, one byte past the limit to catch a longer file, so the buffer
    // never grows: growing would leave the bytes read so far in a freed allocation, unwiped.
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_TOKEN_FILE_BYTES + 1));
    let limit = u64::try_from(MAX_TOKEN_FILE_BYTES + 1).unwrap_or(u64::MAX);
    std::fs::File::open(path)
        .map_err(unreadable)?
        .take(limit)
        .read_to_end(&mut bytes)
        .map_err(unreadable)?;
    if bytes.len() > MAX_TOKEN_FILE_BYTES {
        return Err(invalid(format!(
            "the file is longer than {MAX_TOKEN_FILE_BYTES} bytes"
        )));
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| invalid("not UTF-8".to_owned()))?;
    BotToken::parse(text).map_err(|error| invalid(error.to_string()))
}

#[cfg(test)]
mod tests {
    use polyzing_testkit::tempdir::TempDir;

    use super::*;

    /// A token of the shape Discord issues; the first part is the base64 of 123456789012345678.
    const TOKEN: &str = "MTIzNDU2Nzg5MDEyMzQ1Njc4.Zz9fake.fake-signature_part_for_tests";

    fn with_file(contents: &[u8]) -> (TempDir, Result<DiscordBotConfig, ConfigError>) {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("discord_token");
        std::fs::write(&path, contents).unwrap();
        let parsed = DiscordBotConfig::from_env(&Env::from_pairs([(
            TOKEN_FILE,
            path.display().to_string(),
        )]));
        (dir, parsed)
    }

    #[test]
    fn unset_or_blank_means_no_bot() {
        assert!(
            DiscordBotConfig::from_env(&Env::default())
                .unwrap()
                .token
                .is_none()
        );
        for blank in ["", "  "] {
            let parsed = DiscordBotConfig::from_env(&Env::from_pairs([(TOKEN_FILE, blank)]));
            assert!(parsed.unwrap().token.is_none(), "{blank:?}");
        }
        assert_eq!(
            DiscordBotConfig::default().redacted(),
            [ConfigLine {
                variable: TOKEN_FILE,
                value: String::new(),
            }]
        );
    }

    #[test]
    fn the_token_is_read_from_the_file_and_never_shown() {
        let (dir, parsed) = with_file(format!("{TOKEN}\n").as_bytes());
        let config = parsed.unwrap();
        let file = config.token.as_ref().unwrap();
        assert_eq!(file.token.application_id().get(), 123_456_789_012_345_678);
        let shown = format!("{config:?} {:?}", config.redacted());
        assert!(!shown.contains(TOKEN), "{shown}");
        assert!(!shown.contains("fake-signature"), "{shown}");
        assert_eq!(
            config.redacted()[0].value,
            dir.path().join("discord_token").display().to_string()
        );
    }

    #[test]
    fn a_bad_file_is_refused_naming_the_variable_without_echoing_it() {
        let missing = DiscordBotConfig::from_env(&Env::from_pairs([(
            TOKEN_FILE,
            "/nonexistent/discord_token",
        )]))
        .unwrap_err();
        assert!(
            matches!(
                missing,
                ConfigError::Unreadable {
                    variable: TOKEN_FILE,
                    ..
                }
            ),
            "{missing:?}"
        );
        let dir = TempDir::new().unwrap();
        let not_a_file = DiscordBotConfig::from_env(&Env::from_pairs([(
            TOKEN_FILE,
            dir.path().display().to_string(),
        )]))
        .unwrap_err();
        assert!(
            not_a_file.to_string().starts_with(TOKEN_FILE),
            "{not_a_file}"
        );
        let secretish = "s3cr3t-not-a-token";
        let long = "A".repeat(5000);
        for contents in [
            b"".as_slice(),
            b"\n",
            secretish.as_bytes(),
            b"MTIz.only-two",
            b"bm90LWFuLWlk.Zz9fake.sig",
            b"\xff\xfe.a.b",
            long.as_bytes(),
            format!("{TOKEN} trailing").as_bytes(),
        ] {
            let (_dir, parsed) = with_file(contents);
            let error = parsed.unwrap_err();
            let shown = format!("{error} {error:?}");
            assert!(shown.starts_with(TOKEN_FILE), "{shown}");
            assert!(!shown.contains(secretish), "{shown}");
            assert!(!shown.contains("Zz9fake"), "{shown}");
        }
    }

    #[test]
    fn a_file_of_the_largest_length_is_read_and_one_byte_more_is_refused() {
        let padded = |len: usize| {
            let mut contents = TOKEN.as_bytes().to_vec();
            contents.resize(len, b'\n');
            contents
        };
        let (_dir, parsed) = with_file(&padded(MAX_TOKEN_FILE_BYTES));
        assert!(parsed.unwrap().token.is_some());
        let (_dir, parsed) = with_file(&padded(MAX_TOKEN_FILE_BYTES + 1));
        let error = parsed.unwrap_err();
        assert!(
            error.to_string().contains("longer than 4096 bytes"),
            "{error}"
        );
    }
}
