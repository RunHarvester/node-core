# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.1] - <RELEASE_DATE>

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

[Unreleased]: https://github.com/RunHarvester/node-core/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/RunHarvester/node-core/releases/tag/v0.1.1
