use std::time::Duration;

/// Bumped only on incompatible wire changes; the gateway rejects other versions.
pub const PROTOCOL_VERSION: u32 = 2;

/// WebSocket path the node connects to on the gateway.
pub const TUNNEL_PATH: &str = "/v1/tunnel";

pub const HEADER_PROTOCOL_VERSION: &str = "x-rh-protocol-version";
pub const HEADER_APP_VERSION: &str = "x-rh-node-version";
pub const HEADER_NODE_ID: &str = "x-rh-node-id";
pub const HEADER_TIMESTAMP: &str = "x-rh-node-timestamp";
pub const HEADER_SIGNATURE: &str = "x-rh-node-signature";

/// Optional upgrade header a constrained node sends to cap its session, as `streams=N` (see [`crate::limits`]).
/// Nodes that do not send it get [`MAX_STREAMS_PER_NODE`].
pub const HEADER_NODE_LIMITS: &str = "x-rh-node-limits";

/// Optional upgrade header listing what a node can do beyond plain TCP streams, comma separated. A node that predates
/// a capability does not send it, and the gateway never asks it for that: this is how the protocol grows without a
/// version bump (the version is only for incompatible changes).
pub const HEADER_NODE_CAPABILITIES: &str = "x-rh-node-capabilities";

/// The node relays UDP datagrams ([`crate::udp`], [`crate::GatewayFrame::UdpAssociate`]).
pub const CAPABILITY_UDP: &str = "udp";

/// The owner switched the local-network flag on: the node reaches private addresses for the owner's own flows
/// ([`crate::OpenRequest::owner`]), and the gateway may mark flows as the owner's. Never announced otherwise.
pub const CAPABILITY_LAN: &str = "lan";

/// A UDP association with no datagram in either direction for this long is closed by the gateway, so
/// an abandoned association does not hold its sockets forever.
pub const UDP_ASSOCIATION_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Whether a `x-rh-node-capabilities` value lists `capability`.
pub fn has_capability(header_value: &str, capability: &str) -> bool {
    header_value
        .split(',')
        .any(|listed| listed.trim().eq_ignore_ascii_case(capability))
}

/// Header on a refused upgrade naming why, when the status alone is ambiguous.
pub const HEADER_REFUSAL_REASON: &str = "x-rh-refusal-reason";

/// `400` + this reason: the signature timestamp is outside [`AUTH_MAX_SKEW_SECS`]; the node's clock is off.
pub const REFUSAL_CLOCK_SKEW: &str = "clock_skew";

/// `429` + this reason on a worker request: the task is over its abuse threshold (step 1 slowdown); retrying later is
/// the answer, the route is fine.
pub const REFUSAL_RATE_LIMITED: &str = "rate_limited";

/// `403` + this reason on a worker request: the task is blocked for abuse (steps 2 to 4); the route is fine.
pub const REFUSAL_ABUSE_BLOCKED: &str = "abuse_blocked";

/// `400` + this reason: the device signature does not match the registered key.
pub const REFUSAL_DEVICE_SIGNATURE: &str = "device_signature";

/// HTTP status the gateway returns during the upgrade when the app is below the minimum version.
pub const HTTP_UPGRADE_REQUIRED: u16 = 426;

/// Accepted clock skew for signed connection attempts.
pub const AUTH_MAX_SKEW_SECS: u64 = 300;

/// Largest WebSocket message and frame either side accepts. yamux frames stay below 64 KiB and the byte stream
/// coalesces at most two of them, so this leaves wide headroom while refusing multi-megabyte allocations.
pub const MAX_WEBSOCKET_MESSAGE_BYTES: usize = 1024 * 1024;

/// Upper bound for the JSON header that opens a proxied stream.
pub const MAX_OPEN_FRAME_BYTES: usize = 1024;

/// Parallel proxied connections per node; extra opens wait for a free slot.
pub const MAX_STREAMS_PER_NODE: usize = 256;

/// How often the gateway pings each tunnel. Idle WebSockets are cut by Cloudflare after ~100 s and by nginx after
/// `proxy_read_timeout` (60 s); a ping every 25 s keeps traffic below both.
pub const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(25);

/// Time the node has to answer a ping before the gateway drops its tunnel.
pub const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);

/// Missed ping intervals after which the node treats a silent tunnel as dead and reconnects.
pub const DEAD_PEER_AFTER: u32 = 3;
