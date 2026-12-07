# RunHarvester Node core

[![CI](https://github.com/RunHarvester/node-core/actions/workflows/ci.yml/badge.svg)](https://github.com/RunHarvester/node-core/actions/workflows/ci.yml)
[![License: GPL-3.0-or-later](https://img.shields.io/badge/license-GPL--3.0--or--later-blue)](LICENSE)
[![Protocol: Apache-2.0](https://img.shields.io/badge/protocol-Apache--2.0-blue)](LICENSE-APACHE)
[![Release](https://img.shields.io/github/v/tag/RunHarvester/node-core?label=release)](https://github.com/RunHarvester/node-core/tags)

The shared Rust core of [RunHarvester Node](https://docs.runharvester.com/node): the tunnel protocol, the headless node
runtime and signed self-updates. The desktop app, the command-line node, the Android app and the ESP32 firmware are
built on these crates.

RunHarvester Node lets your RunHarvester jobs reach websites through a connection you own: a computer, a phone or a
small board at home or in the office. The node dials out to the RunHarvester gateway over an encrypted WebSocket and
never opens an inbound port. It only opens connections to public addresses on web ports, never into your local
network, and it never records which sites it carried.

> Looking for the app? Install it from [node-desktop](https://github.com/RunHarvester/node-desktop) (Windows, macOS,
> Linux), [node-mobile](https://github.com/RunHarvester/node-mobile) (Android) or flash
> [node-esp32](https://github.com/RunHarvester/node-esp32) (ESP32-S3 board).

## How it works

```mermaid
flowchart LR
    subgraph device["Your device"]
        apps["Desktop app, rh-node CLI,<br/>Android app"] --> core["rh-node-core"]
        esp["ESP32 firmware"]
        core --> proto["rh-tunnel-protocol"]
        core --> update["rh-node-update"]
        esp --> proto
        esp --> update
    end
    proto == "outbound WSS tunnel (yamux)" ==> gateway["RunHarvester gateway"]
    core -- "HTTPS: sign-in, registration, config" --> api["RunHarvester API"]
    update -- "HTTPS: signed manifest, artifacts" --> releases["runharvester.com and GitHub Releases"]
    proto -- "TCP 80/443, UDP 443,<br/>public addresses only" --> web["Websites"]
```

1. **Sign-in.** The app signs in with OAuth (authorization code with PKCE in a browser, a pasted code on headless
   machines, the device flow on the ESP32), generates an ed25519 device key locally and registers its public half.
2. **Tunnel.** The node opens `wss://…/v1/tunnel`, signs the upgrade with its device key, and serves yamux streams
   that the gateway opens: one stream per proxied connection.
3. **Each connection.** The node resolves the target itself, checks the address against `net_policy`, connects, and
   pipes bytes. Limits (speed, daily and monthly volume, schedule, battery and metered network) are enforced locally;
   accounting and access control happen on the server.
4. **Updates.** The node checks a signed manifest, verifies the ed25519 signature and the SHA-256 of the artifact, and
   installs only newer versions.

The full wire contract, the API the node calls and the update rules are in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Crates

| Crate | What it is | License |
| --- | --- | --- |
| [`rh-tunnel-protocol`](crates/rh-tunnel-protocol) | yamux over WebSocket, stream frames, device signature, address policy, protocol constants | Apache-2.0 |
| [`rh-node-core`](crates/rh-node-core) | headless node: sign-in, device key, secret store, tunnel loop, limits, schedule, state, statistics | GPL-3.0-or-later |
| [`rh-node-update`](crates/rh-node-update) | signed release manifest, update decision, download and install; the `rh-node-release` signing tool | GPL-3.0-or-later |

### Cargo features

| Crate | Feature | Default | Effect |
| --- | --- | --- | --- |
| `rh-node-core` | `keychain` | on | secrets in the OS keychain (Windows Credential Manager, macOS Keychain, Secret Service on Linux); off, they live in an owner-only `0600` file |
| `rh-node-update` | `client` | on | HTTP download, install and the `rh-node-release` binary; off leaves the manifest format, its signature check and the update decision (used by the ESP32 firmware) |
| `rh-node-update` | `self-update` | on | download and install new builds; a store build turns it off and only reports new versions |
| `rh-node-update` | `keychain` | on | marks a build that keeps secrets in the keychain, so it never updates itself into a build without one |
| `rh-tunnel-protocol` | `dev-insecure` | off | allows plain `ws://` and `http://` to private LAN addresses for development; never enabled in a release, and the release workflows check it |

## Use it in your project

The crates are not published on crates.io. Depend on a tag of this repository:

```toml
[dependencies]
rh-node-core = { git = "https://github.com/RunHarvester/node-core", tag = "v0.1.1" }
rh-node-update = { git = "https://github.com/RunHarvester/node-core", tag = "v0.1.1", default-features = false }
```

Configuration lives in [`rh_node_core::config`](crates/rh-node-core/src/config.rs). The defaults point at production;
the desktop app and the CLI let environment variables override them:

| Variable | Default | Meaning |
| --- | --- | --- |
| `RH_NODE_API_URL` | `https://api.runharvester.com` | the API |
| `RH_NODE_SITE_URL` | `https://app.runharvester.com` | the website used for sign-in |
| `RH_NODE_UPDATE_MANIFEST_URL` | `https://runharvester.com/node/releases/manifest.json` | the signed release manifest (CLI) |
| `RH_NODE_DATA_DIR` | per-user data directory | settings, counters, the secrets file |
| `RH_NODE_SECRET_STORE` | `auto` | `file` keeps secrets in the owner-only file instead of the keychain |

Plain `http://` is accepted only for loopback addresses, so a build can point at a local server but never at a
plain-text server on the network.

## Build and test

Requirements: Rust stable (edition 2024) with `rustfmt` and `clippy`. On Linux the keychain needs
`sudo apt install pkg-config libdbus-1-dev`.

```sh
cargo build --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

The tests run a fake API and gateway in-process (`axum`), so they need no network and no account.

The release signing tool:

```sh
cargo run --release -p rh-node-update --bin rh-node-release -- --help
```

## Security

- The node only dials out; there is nothing to connect to on your machine.
- Addresses are checked after the node's own DNS lookup: private, loopback, link-local and reserved ranges are refused
  for everyone; the owner can open the local network for their own jobs only, on that device.
- The device key never leaves the device; each tunnel upgrade is signed and can be used once.
- Updates are accepted only with a valid signature from the key compiled into the app; the private key is never on a
  server or in CI.
- The server does not trust the client: traffic is counted, limits are enforced and access is checked on the server.

Report vulnerabilities privately, see [SECURITY.md](SECURITY.md).

## Related repositories

| Repository | What |
| --- | --- |
| [node-desktop](https://github.com/RunHarvester/node-desktop) | desktop app for Windows, macOS and Linux, and the `rh-node` CLI |
| [node-mobile](https://github.com/RunHarvester/node-mobile) | Android app |
| [node-esp32](https://github.com/RunHarvester/node-esp32) | firmware for ESP32-S3 boards |
| [Documentation](https://docs.runharvester.com/node) | installation, updates, security and privacy, FAQ |

## Contributing

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) (commits need a DCO sign-off) and the
[Code of Conduct](CODE_OF_CONDUCT.md). Rules for working in this codebase, for people and coding agents alike, are in
[AGENTS.md](AGENTS.md).

## License

Copyright (C) 2026 Isentró Kft.

- `rh-node-core` and `rh-node-update`: [GPL-3.0-or-later](LICENSE).
- `rh-tunnel-protocol`: [Apache-2.0](LICENSE-APACHE), so that other implementations of the protocol can use it.

"RunHarvester" and the RunHarvester logo are trademarks of Isentró Kft.; see [TRADEMARKS.md](TRADEMARKS.md) and
[NOTICE](NOTICE).
