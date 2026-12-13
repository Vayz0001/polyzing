# PolyZing

PolyZing turns events from your apps into alerts. Run it on your own host, send a connector event, and choose which rules put it in the web inbox, post it to Discord or send a signed webhook. Apps can also read alerts over HTTP or follow the live stream. The inbox and delivery queue share one SQLite database: alerts are stored before delivery, and a retry can deliver the same alert twice.

**Status:** pre-release. No version is tagged yet; v0.1.0 is planned. Connector alerts and delivery are usable. The built-in Polymarket sources (Polygon chain logs, the Data API, Gamma and CLOB market data) are built and usable within the limits in [Configuration](docs/configuration.md); each runs only while a rule needs it. PolyZing does not take wallet keys or place orders.

**Start here:** follow the [Docker Compose quickstart](docs/self-hosting.md#quickstart), sign in and open **Connector**. Create a source with its default rule, then choose **Send test event** and open the alert. No Discord account or external feed is needed.

| I want to… | Guide |
|---|---|
| Run behind HTTPS, back up or restore an instance | [Self-hosting](docs/self-hosting.md) · [Configuration](docs/configuration.md) |
| Send events or consume alerts | [Connector API and examples](docs/connector-api.md) |
| Filter events, control frequency or route alerts | [Rules](docs/rules.md) · [Discord](docs/discord.md) |
| Understand credentials and where data goes | [Security](docs/security.md) · [Privacy](docs/privacy.md) |

PolyZing is an independent open-source project, not affiliated with or endorsed by Polymarket. Alerts are for informational use only, not financial or trading advice.

## Development

`./check` is what passes. Run it before you open a pull request. CI runs the same script.

It needs these tools:

- cargo, with the toolchain version pinned by `rust-toolchain.toml`
- cargo-deny 0.22.0
- gitleaks
- shellcheck
- Python 3 with PyYAML for the OpenAPI checks

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to contribute and [SECURITY.md](SECURITY.md) for reporting vulnerabilities.

## License

MIT. See [LICENSE](LICENSE).
