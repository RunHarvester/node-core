# AGENTS.md

Working rules for this repository, for people and coding agents alike. Read it before the first change. When a rule
here and a habit disagree, the rule wins; when a rule blocks a sensible change, say so in the pull request instead of
working around it.

## What this repository is

The shared core of RunHarvester Node, a Rust workspace of three crates. Four products depend on it through a git tag:
the desktop app and CLI (`node-desktop`), the Android app (`node-mobile`) and the ESP32 firmware (`node-esp32`, which
uses only `rh-tunnel-protocol` and `rh-node-update` without default features). A closed gateway links
`rh-tunnel-protocol`. Every change here is a change to all of them, so compatibility is the first question for every
pull request.

## Layout

| Path | What |
| --- | --- |
| `crates/rh-tunnel-protocol/` | wire protocol: `constants.rs` (headers, limits, timeouts), `auth.rs` (device signature), `open.rs` (stream frames), `net_policy.rs` (what a node may open), `session.rs`, `ws.rs`, `udp.rs`, `limits.rs`. **Apache-2.0.** |
| `crates/rh-node-core/` | headless node: `config.rs` (all product addresses, env overrides), `oauth.rs`, `api.rs`, `secrets.rs`, `tunnel.rs`, `relay.rs`, `access.rs`, `limits.rs`, `gate.rs`, `bandwidth.rs`, `state.rs`, `stats.rs`, `runner.rs`, `node.rs` (the public facade) |
| `crates/rh-node-core/tests/` | integration tests against an in-process fake API and gateway (`tests/common`) |
| `crates/rh-node-update/` | `manifest.rs` (format, signature, `RELEASE_PUBLIC_KEY`, `DEFAULT_MANIFEST_URL`), `decision.rs`, `download.rs`, `install.rs`, `platform.rs` (artifact keys), `updater.rs`, `macos.rs`, `release.rs` and `src/bin/rh-node-release.rs` (signing tool) |
| `docs/ARCHITECTURE.md` | the client contract: handshake, frames, API, update rules |

## Commands

Run from the repository root. All four must pass before a commit:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build -p rh-node-update --no-default-features   # the ESP32 subset must keep building
```

On Linux install `pkg-config libdbus-1-dev` first (keychain). Tests use no network; a test that needs the internet does
not belong in this repository.

## Rules

### Compatibility

- `PROTOCOL_VERSION` changes only for an incompatible change, and only together with a gateway release. Prefer
  growing the protocol through optional headers and capabilities (`x-rh-node-capabilities`): an old node never sends
  them and the gateway never asks it for them.
- A node must keep understanding the frames older gateways send, and older nodes must not break on new frames; when
  adding a frame, write down how an old peer reacts (see `GatewayFrame::Ping`).
- The manifest format (`schema: 1`), artifact keys in `platform.rs` and the signing context `rh-node-auth:v2` are
  contracts with shipped apps. Never rename an existing key; add new ones.
- `rh-tunnel-protocol` stays Apache-2.0 and its dependencies stay permissively licensed, because closed software links
  it. Do not move GPL code into it.
- Public API of the crates is used by sibling repositories. A breaking change needs a new tag and pull requests in
  the dependants; mention them in the pull request.

### Security invariants (never weaken; changes need the maintainer)

- `RELEASE_PUBLIC_KEY` in `crates/rh-node-update/src/manifest.rs` is the trust anchor of every update. Do not change
  it, do not add test keys to production paths, and never commit a private key or a signature made with one.
- The signature is verified before any manifest field is read; hashes are checked before anything is installed;
  versions never go down; an expired manifest is refused. Keep every one of these checks and their tests.
- `net_policy` decides what the node may reach. Adding an allowed range or port is a security change: it needs tests
  for IPv4, IPv6 and the IPv6 forms that embed IPv4.
- Plain-text URLs are allowed only to loopback, or to private LAN addresses in `dev-insecure` builds. No release path
  may enable `dev-insecure`.
- The node never logs, stores or displays target hosts of proxied connections. Only volumes and counts.
- The device key and the refresh token stay in the secret store; never print them, never put them in errors.

### Code

- Comments and doc comments are English and explain why: the constraint, the trade-off, the incident. Do not narrate
  what the next line does.
- No ticket, task or decision IDs anywhere: not in code, test names, comments, commit messages or docs. Explain the
  reason in words; name tests after the behaviour they prove (`a_refresh_token_is_used_once`, not `case_17`).
- No personal or environment data: no absolute paths of a machine, user names, e-mail addresses, serial ports,
  internal hosts or IP addresses, tokens. Examples use `example.com` and the documentation ranges `192.0.2.0/24`,
  `198.51.100.0/24`, `203.0.113.0/24`.
- Product addresses exist in one place: `rh_node_core::config` (`DEFAULT_*`) and `rh_node_update::DEFAULT_MANIFEST_URL`.
  New settings get a `RH_NODE_*` environment override documented in the module doc comment.
- Errors carry enough context to act on and nothing secret. No `unwrap()` on input from the network or disk.
- Keep dependencies few. A new dependency needs a reason in the pull request and a GPL-3.0-compatible license
  (permissive only for `rh-tunnel-protocol`).
- Tests come with behaviour changes: a branch, a boundary, an error path, a security rule. Extend the existing test
  files before adding new ones.

### Commits and pull requests

- [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/): `feat(tunnel): …`, `fix(update): …`,
  `docs: …`, `refactor(core): …`, `test: …`, `ci: …`, `chore: …`. Scopes: `protocol`, `core`, `update`, `tunnel`,
  `api`, `release`.
- Every commit is signed off for the [DCO](https://developercertificate.org/): `git commit -s`. Use the identity of
  the person responsible for the change.
- Turn on the repository hooks once per clone: `git config core.hooksPath .githooks`. The `commit-msg` hook rejects a
  subject that is not Conventional Commits or a message without a sign-off; CI checks the same and the pull request title.
- One logical change per pull request, with the commands you ran and their result. User-visible changes go under
  "Unreleased" in `CHANGELOG.md`.

## What not to do

- Do not push to `main`, create tags or releases, or change repository settings; those are maintainer actions.
- Do not edit `.github/workflows/` permissions, add `pull_request_target`, or reference an action by tag instead of a
  full commit SHA.
- Do not commit generated build output, logs, keys, `.env` files or local `.cargo/config.toml` overrides.
- Do not reformat or reorganise code you are not otherwise changing.
