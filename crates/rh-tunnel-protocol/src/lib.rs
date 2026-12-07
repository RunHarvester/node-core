//! Wire protocol between a RunHarvester Node and the gateway.
//!
//! The node dials out to the gateway over WebSocket (TLS on 443 in production), so no inbound port is opened on
//! the participant's network. Inside the WebSocket the two sides run a yamux session. The gateway opens one yamux
//! stream per proxied connection, writes a [`GatewayFrame::Open`], and the node answers with an [`OpenResponse`] before
//! the stream becomes a raw byte pipe to the target.

pub mod auth;
pub mod constants;
pub mod limits;
pub mod net_policy;
pub mod open;
pub mod session;
pub mod udp;
pub mod ws;

pub use auth::{NodeAuth, NodeAuthError, NodeKey};
pub use limits::SessionLimits;
pub use open::{GatewayFrame, OpenError, OpenRequest, OpenResponse, ShutdownReason};
pub use session::{Opener, RELAY_BUFFER_BYTES, Session, SessionError};
