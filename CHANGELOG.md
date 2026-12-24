# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.3] - 2026-12-24

### Fixed

- A node's tunnel no longer drops under many parallel connections. The gateway frees a slot as soon as its end of a
  stream is gone, while the node still counted the stream until its handler finished; yamux then ended the whole
  session on stream 257. The node's yamux now takes as many streams as its receive window covers (384 by default),
  `rh-node-core` refuses a single stream over 256 instead, and a target connect stops as soon as the gateway gives up.
- A website that keeps its connection open after the gateway's end is gone no longer holds one of those streams for good:
  once one side has finished, 60 s without data end the other.
- UDP: a datagram to a closed port no longer ends the whole association on Windows, and a failed lookup is tried again
  instead of cutting the name off for as long as the association lives.
- One domain with broken name servers no longer switches DNS over HTTPS off for every other name.
- Turning the node off while it refreshes its access token no longer signs it out, and signing out revokes the token
  that is current at that moment.
- Reconnects back off when the gateway accepts tunnels and drops them at once. A dropped `tunnel::serve` closes its
  tunnel.
- A stopped node reports no open sessions, so a waiting update can install.
- `rh-node-update`: "Restart now" installs an update while automatic install is off; an update that waits for open
  sessions follows the setting when it is turned off and is checked again at the regular interval.
- `settings.json` and the traffic counters survive a power cut during a write.
- The sign-in page in the browser no longer says "Signed in" after a refused sign-in.

### Security

- Address policy: only `2000::/3` counts as public IPv6. Local-use NAT64 `64:ff9b:1::/48`, IPv4-translated
  `::ffff:0:0:0/96`, site-local `fec0::/10`, `3fff::/20` and the rest of `2001::/23` could reach private addresses.
- The node refuses its own public addresses and the devices of its own IPv6 network (the same /64), which have global
  addresses but sit behind the owner's firewall.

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

[Unreleased]: https://github.com/RunHarvester/node-core/compare/v0.1.3...HEAD
[0.1.3]: https://github.com/RunHarvester/node-core/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/RunHarvester/node-core/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/RunHarvester/node-core/releases/tag/v0.1.1
