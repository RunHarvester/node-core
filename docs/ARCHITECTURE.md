# RunHarvester Node: architecture and client contract

This page is the contract the crates of this repository implement: how a node signs in, how it opens its tunnel, what
travels inside the tunnel, and how it updates itself. Everything here is visible to the node and can be checked
against the code. Server internals (how the gateway and the API are deployed and operated) are not part of the
contract and are not described here.

## Components

```mermaid
flowchart LR
    owner["Your RunHarvester jobs<br/>(and accounts you share the node with)"] --> gw["RunHarvester gateway"]
    node["Node app<br/>(desktop, CLI, Android, ESP32)"] == "outbound WSS tunnel, yamux streams" ==> gw
    node -- "HTTPS: sign-in, device registration, config" --> api["RunHarvester API"]
    node -- "TCP 80/443, UDP 443 to public addresses" --> web["Websites"]
```

- The node always dials out: `wss://<gateway>/v1/tunnel`. It never listens on a port that the internet can reach.
- Clients never get a raw endpoint of the node. Their connections reach the gateway, and the gateway opens one stream
  per connection inside the node's tunnel.
- The gateway counts the bytes of every connection on its side. The app's own counters are for display only, so a
  modified client cannot change what is billed or limited.

## Crates

| Crate | Purpose | License | Used by |
| --- | --- | --- | --- |
| `rh-tunnel-protocol` | yamux over WebSocket, stream frames, device signature, address policy, protocol constants | Apache-2.0 | every node and the gateway |
| `rh-node-core` | headless node: sign-in, device key, token store, tunnel loop, limits, schedule, state, statistics | GPL-3.0-or-later | desktop app, CLI, Android |
| `rh-node-update` | signed release manifest, update decision, download, install; the `rh-node-release` signing tool | GPL-3.0-or-later | desktop app, CLI; ESP32 (manifest and decision only) |

The applications live in [node-desktop](https://github.com/RunHarvester/node-desktop) (`rh-node-app`, `rh-node`),
[node-mobile](https://github.com/RunHarvester/node-mobile) and [node-esp32](https://github.com/RunHarvester/node-esp32).
The gateway is a separate, closed service; it links `rh-tunnel-protocol`, which is why that crate is Apache-2.0.

## Tunnel handshake (node to gateway)

The node sends a WebSocket upgrade to `GET /v1/tunnel` with these headers:

| Header | Value |
| --- | --- |
| `Authorization` | `Bearer <node access token>` |
| `x-rh-protocol-version` | `2` |
| `x-rh-node-version` | app version, e.g. `0.1.1` |
| `x-rh-node-id` | node id returned by device registration |
| `x-rh-node-timestamp` | unix seconds |
| `x-rh-node-signature` | ed25519 over `rh-node-auth:v2:{node_id}:{timestamp}:{sec_websocket_key}`, base64url without padding |
| `x-rh-node-capabilities` | optional, comma separated: `udp` (relays UDP), `lan` (the owner allowed the local network) |
| `x-rh-node-limits` | optional, `streams=N` for constrained nodes (the ESP32 sends `streams=16`); without it the gateway allows 256 streams |

`sec_websocket_key` is the request's own `Sec-WebSocket-Key`, so a signature is bound to exactly one upgrade, and the
gateway refuses a signature it has already accepted. The timestamp must be within ±300 s of the gateway's clock. The
device key is generated on the device at the first sign-in; only its public half is ever sent (at registration).

Gateway answers and what the node does:

| Answer | Meaning | Node reaction |
| --- | --- | --- |
| `101` | tunnel open | serve streams |
| `400` + `x-rh-refusal-reason: clock_skew` | timestamp outside ±300 s | retry with backoff, sign-in kept |
| `400` + `x-rh-refusal-reason: device_signature` | signature malformed, not matching the registered key, or already used | retry with backoff, sign-in kept |
| `401` | missing or invalid access token | refresh the access token once; if that fails, signed out (sign-in forgotten) |
| `403` | node revoked on the website | access revoked (sign-in forgotten) |
| `426` | app below the minimum version, or another protocol version | update required (install an update at once where self-update exists) |
| `503` | gateway temporarily unavailable | retry with backoff, sign-in kept |

Any other failure is retried with a growing, capped delay.

Both sides cap WebSocket messages and frames at 1 MiB (`MAX_WEBSOCKET_MESSAGE_BYTES`); yamux frames are at most
64 KiB.

Plain-text transport: the node refuses a gateway URL that is not `wss://` and API, site and update manifest URLs that
are not `https://`, unless the host is loopback (`127.0.0.0/8`, `::1`, `localhost`), which local tests use. The
`dev-insecure` feature of `rh-tunnel-protocol` also allows private LAN addresses; release builds never enable it, and
their workflows check that.

## Inside the tunnel

The gateway opens one yamux stream per proxied connection and writes a length-prefixed (big-endian `u16`) JSON
`GatewayFrame` of at most 1 KiB:

- `{"type":"open","host":"example.com","port":443}`: the node resolves the name itself, checks the result against its
  address policy, connects, and answers `{"ok":true}` or
  `{"ok":false,"error":"forbidden_address|forbidden_port|dns_failed|connect_failed|unavailable"}`. After `ok` the
  stream is a raw byte pipe.
- `{"type":"udp_associate"}`: only for nodes that announced `udp`. The node answers `{"ok":true}` and the stream then
  carries datagrams in both directions (UDP 443 to public addresses only). An association idle for 300 s is closed.
- `{"type":"ping"}`: the node answers `{"ok":true}` on the same stream and closes it.
- `{"type":"shutdown","reason":"access_revoked|update_required|replaced"}`: the node stops the tunnel and shows the
  reason; `access_revoked` disables reconnects until a new sign-in, `replaced` means the same node connected again
  elsewhere.

### Address policy

`rh_tunnel_protocol::net_policy` decides what a node may open, after its own DNS lookup:

- Connections of other accounts: TCP 80 and 443 and UDP 443, public addresses only.
- Never: private, loopback, link-local, multicast and reserved ranges, IPv6 outside `2000::/3`, and IPv6 forms that
  carry a forbidden IPv4 address (IPv4-mapped, IPv4-compatible `::/96`, NAT64, 6to4 `2002::/16`, all of Teredo
  `2001::/32`).
- Never, although public: the node's own addresses and its own IPv6 network (the same /64).
- The owner's own connections may reach the private networks of the node's LAN (`10/8`, `172.16/12`, `192.168/16`) on
  any port only when the owner switched "allow local network" on, on that device. The gateway marks such a flow with
  `"owner":true` only for a node that announced `lan`. Loopback and the node itself stay closed in every case.

### Keepalive and dead peers

Proxies on the way may close a WebSocket that is idle for about a minute, and yamux sends nothing on its own while
idle.

| Constant (`rh_tunnel_protocol::constants`) | Value | Meaning |
| --- | --- | --- |
| `KEEPALIVE_INTERVAL` | 25 s | the gateway pings every tunnel this often |
| `KEEPALIVE_TIMEOUT` | 10 s | an unanswered ping after this long makes the gateway close the tunnel |
| `DEAD_PEER_AFTER` | 3 | the node reconnects when the gateway opens no stream at all for 3 x 25 s = 75 s |

A node that predates the ping frame fails to parse it and resets the stream; the gateway counts that reset as an
answer, so older nodes stay connected.

## Public node API

Base URL `https://api.runharvester.com` (`rh_node_core::config::DEFAULT_API_URL`). Bearer = the node access token,
scope `node`. That token cannot call scraping, billing or any other API.

| Method | Path | Used by | Body and result |
| --- | --- | --- | --- |
| POST | `/api/v1/node-auth/token` | all | `grant_type=authorization_code` (`code`, `code_verifier`, `redirect_uri`, `client_id=runharvester-node`), `grant_type=refresh_token` (`refresh_token`, `client_id`) or `grant_type=urn:ietf:params:oauth:grant-type:device_code` (`device_code`, `client_id`) → `{access_token, refresh_token, token_type:"Bearer", expires_in, scope:"node"}`; refresh tokens rotate |
| POST | `/api/v1/node-auth/device` | ESP32 | `client_id` → `{device_code, user_code, verification_uri, verification_uri_complete, expires_in, interval}` (OAuth device flow, RFC 8628) |
| POST | `/api/v1/node-auth/validate` | Android | `{redirect_uri, client_id}` → `2xx` when the server accepts that redirect URI; the app then signs in through its deep link |
| POST | `/api/v1/node-auth/revoke` | all | `{token}` → `{status:"revoked"}` |
| GET | `/api/v1/node/config` | all | `{gateway_url, min_version, account:{user_id, email}}` |
| POST | `/api/v1/node/devices` | all | `{public_key, name, platform, app_version}` → `{id, name, status}`; the same key always gives the same node |
| PATCH | `/api/v1/node/devices/{id}` | desktop, Android | `{name}` |
| GET | `/api/v1/node/devices/{id}/access` | desktop, Android | `{items:[{user_id, email_masked, status:"pending"\|"active", created_at}]}` |

Access for the node token is read-only: invitations and removals of other accounts are made on the website, so a
stolen device token cannot hand the node to anyone.

### Sign-in (authorization code with PKCE)

1. The app starts a loopback listener `http://127.0.0.1:{port}/callback` and opens
   `{site}/node/authorize?response_type=code&client_id=runharvester-node&redirect_uri=...&code_challenge=...&code_challenge_method=S256&state=...`.
2. The website shows what the app will be allowed to do (register this device as a node, carry traffic, read its own
   statistics) and, on approval, redirects to the loopback with `code` and `state`.
3. The app exchanges the code at `/api/v1/node-auth/token`.
4. The app registers the device at `POST /api/v1/node/devices` after every sign-in, even when it remembers its node
   id: a fresh grant is bound to the node, and a revoked node is reactivated, only by that call.

Machines without a browser use `redirect_uri={site}/node/code`: the website shows a code to paste into
`rh-node login --manual`. Android uses the `com.runharvester.node:/callback` deep link when `/node-auth/validate`
accepts it and falls back to the loopback flow otherwise. The ESP32 uses the device flow: the screen shows a QR code
and a short code that the owner approves on a phone.

## Updates

The release manifest is served at `https://runharvester.com/node/releases/manifest.json`
(`rh_node_update::DEFAULT_MANIFEST_URL`) with a detached signature at `manifest.json.sig` (base64 ed25519 over the exact
manifest bytes). The public key is compiled into the apps (`RELEASE_PUBLIC_KEY`). The private key is kept offline by
the maintainer; it is not stored on any server or in CI, and every manifest is signed locally with `rh-node-release`.

Artifacts can live anywhere reachable over `https` (the GitHub Releases of each app repository, or
`runharvester.com`): their integrity comes from the SHA-256 inside the signed manifest, not from the host.

```json
{
  "schema": 1,
  "available": true,
  "latest": "0.2.0",
  "min_supported": "0.1.0",
  "rollout_percent": 100,
  "expires_at": "2026-12-31T00:00:00Z",
  "releases": [
    {
      "version": "0.2.0",
      "published_at": "2026-12-01T00:00:00Z",
      "notes_url": "https://github.com/RunHarvester/node-desktop/releases/tag/v0.2.0",
      "artifacts": {
        "windows-x86_64": { "url": "https://github.com/...", "sha256": "...", "size": 0 },
        "linux-x86_64-appimage": { "url": "https://github.com/...", "sha256": "...", "size": 0 },
        "linux-x86_64-cli": { "url": "https://github.com/...", "sha256": "...", "size": 0 }
      }
    }
  ]
}
```

Artifact keys: `windows-x86_64`, `windows-aarch64`, `linux-x86_64-appimage`, `linux-x86_64-cli`,
`linux-x86_64-min-cli`, `linux-aarch64-cli`, `linux-armv7hf-cli`, `linux-armv6hf-cli`, `linux-mips-cli`,
`linux-mipsel-cli`, `macos-universal`, `esp32s3-tdisplay` (`rh_node_update::Platform`).

Rules the updater follows:

- Check at start and every 6 hours. Verify the signature before reading any field; a bad signature or hash deletes the
  download and keeps the current version.
- `expires_at` (RFC 3339, inside the signed bytes): once it has passed, the manifest is unusable and nothing is
  installed, not even a mandatory update. This stops a cache or mirror from freezing nodes on an old release by
  replaying a stale signed copy. `rh-node-release sign` refuses an already expired manifest.
- Install only a version greater than the running one; there are no downgrades. Rollback means publishing a newer
  version.
- Rollout: install `latest` only when `sha256(node_id) mod 100 < rollout_percent`.
- Install when the node has no open sessions, otherwise at the next start. The setting "Install updates automatically"
  is on by default; when off, the app only reports the new version.
- Below `min_supported`, or after a `426` / `update_required` from the gateway: install at once, regardless of the
  setting.
- Builds without the `self-update` feature (the Microsoft Store build) check the manifest but never download or
  install; the store updates them. Android updates only through Google Play and does not use this manifest.
- Windows: per-user installer run silently, no admin rights. Linux: replace the AppImage (`$APPIMAGE`) or the `rh-node`
  binary atomically and re-exec. macOS: unpack the new bundle next to the old one and swap them. ESP32: write the
  inactive OTA slot and roll back if the new image never opens a tunnel.
