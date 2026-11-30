# Contributing

PolyZing is in early development. Please read this before you open a pull request.

- Claim an issue first. Comment on it, or open one and say you want to work on it, so two people do not build the same thing.
- One change per pull request.
- `./check` must pass. Paste the tail of its output in the Proof section of the pull request.
- Write commit messages as Conventional Commits, for example `fix: reject empty tenant id`.
- Do not add a dependency without discussing it in the issue first. A new dependency needs vetting, an exact version pin (`=x.y.z`), and a release at least 7 days old.
- Add tests for every change. Tests must not use the network.
- Never use floats for money or sizes. Use the fixed-point types in `polyzing-core::money`.

Read [AGENTS.md](AGENTS.md) for the repo rules, and [SECURITY.md](SECURITY.md) to report a vulnerability.
