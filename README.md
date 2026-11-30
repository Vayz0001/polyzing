# PolyZing

PolyZing is a self-hosted, customizable Polymarket notification hub written in Rust. You define rules, and it sends alerts to a web inbox, Discord and signed webhooks. A connector API lets any other app push events in and receive them out. It reads only public market data and never holds keys or places orders.

Status: Early development, not ready for use.

Not affiliated with Polymarket. PolyZing is an independent project and does not use Polymarket's logo or branding.

## Development

`./check` is what passes. Run it before you open a pull request. CI runs the same script.

It needs these tools:

- cargo, with the toolchain version pinned by `rust-toolchain.toml`
- cargo-deny 0.22.0
- gitleaks
- shellcheck

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to contribute and [SECURITY.md](SECURITY.md) for reporting vulnerabilities.

## License

MIT. See [LICENSE](LICENSE).
