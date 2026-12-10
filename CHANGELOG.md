# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- A node's tunnel no longer drops under many parallel connections. The gateway frees a slot as soon as its end of a
  stream is gone, while the node still counted the stream until its handler finished; yamux then ended the whole
  session on stream 257. The node's yamux now takes as many streams as its receive window covers (384 by default),
  `rh-node-core` refuses a single stream over 256 instead, and a target connect stops as soon as the gateway gives up.

## [0.1.2] - 2026-12-07

### Changed

- Updated dependencies: async-tungstenite 0.35, ed25519-dalek 3, sha2 0.11, base64 0.23, url 2.5.9.
- `rh-tunnel-protocol`: `ByteStream` no longer uses `ws_stream_tungstenite`; `WsEvent` now carries only the close frame
  and errors, and `events()` hands them out once.

## [0.1.1] - 2026-12-07

First public release.

### Added

- `rh-tunnel-protocol`: protocol version 2 over WebSocket with yamux streams; signed upgrade bound to the request's
  `Sec-WebSocket-Key`; `open`, `udp_associate`, `ping` and `shutdown` frames; optional `udp` and `lan` capabilities and
  the `streams=N` limit for constrained nodes; address policy for IPv4 and IPv6.
- `rh-node-core`: sign-in with OAuth (authorization code with PKCE, manual code), device key, secret store (OS keychain
  or owner-only file), tunnel loop with backoff and dead-peer detection, speed, daily and monthly limits, schedule,
  pause on battery and on metered networks, statistics without target hosts.
- `rh-node-update`: signed release manifest with expiry, staged rollout, mandatory minimum version, downloads verified
  by SHA-256 from any `https` host (GitHub Releases included), installers for Windows, Linux AppImage, the Linux CLI
  and macOS bundles; the `self-update` feature that store builds turn off; the `rh-node-release` signing tool.
- Product addresses in one `config` module with `RH_NODE_*` environment overrides.

[Unreleased]: https://github.com/RunHarvester/node-core/compare/v0.1.2...HEAD
[0.1.2]: https://github.com/RunHarvester/node-core/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/RunHarvester/node-core/releases/tag/v0.1.1
