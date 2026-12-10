//! Per-session capacity: how many streams a tunnel carries and how much receive buffering it may hold.
//!
//! Desktop nodes and the gateway use [`SessionLimits::default`]. A memory-constrained node (ESP32) announces a smaller
//! stream count in the `x-rh-node-limits` upgrade header and the gateway honours it.

use yamux::DEFAULT_CREDIT;

use crate::{constants::MAX_STREAMS_PER_NODE, session::MAX_TUNNEL_RECEIVE_WINDOW};

/// Streams yamux accepts on top of [`SessionLimits::max_streams`], for the gateway's control streams (ping, shutdown
/// notice) and for the moment a closed data stream still counts on one side while its replacement is already opening:
/// a stream leaves yamux's table asynchronously, and yamux ends the whole session on one stream too many.
pub const CONTROL_STREAMS: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionLimits {
    /// Streams that carry data (proxied connections) at once; what the `x-rh-node-limits` header announces.
    /// yamux itself is configured for [`CONTROL_STREAMS`] more.
    pub max_streams: usize,
    pub receive_window: usize,
}

impl SessionLimits {
    /// Limits for `max_streams` parallel streams, clamped to `1..=`[`MAX_STREAMS_PER_NODE`]: the header only lowers
    /// the cap, and a node-supplied count must never raise the gateway's buffering or trip yamux's window assert.
    /// yamux guarantees every stream [`DEFAULT_CREDIT`] and cannot lower it, so the connection window is that
    /// guarantee times the count plus [`CONTROL_STREAMS`]; at the cap that is below the desktop default, which is
    /// kept, so `streams(256) == default()`.
    pub fn streams(max_streams: usize) -> Self {
        let max_streams = max_streams.clamp(1, MAX_STREAMS_PER_NODE);

        if max_streams == MAX_STREAMS_PER_NODE {
            return Self::default();
        }

        Self {
            max_streams,
            receive_window: (max_streams + CONTROL_STREAMS) * DEFAULT_CREDIT as usize,
        }
    }

    /// Streams yamux is configured for on both ends. The default stays exactly [`MAX_STREAMS_PER_NODE`]: nodes that
    /// predate the header run yamux at 256 and end the whole session on a 257th stream, so the control headroom of
    /// a default session comes out of its data slots (see [`Self::data_slots`]) instead of on top.
    pub fn yamux_streams(&self) -> usize {
        if *self == Self::default() {
            MAX_STREAMS_PER_NODE
        } else {
            self.max_streams + CONTROL_STREAMS
        }
    }

    /// Streams the node's yamux takes: as many as its receive window covers, never fewer than
    /// [`Self::yamux_streams`] (384 for the default). The gateway frees a slot once its end of a stream is gone, while
    /// the node still counts the stream until its handler lets go (a target connect or write still running), and yamux
    /// ends the whole session on one stream over its cap: the room above the gateway's count absorbs that lag, and the
    /// node refuses streams over [`Self::yamux_streams`] itself.
    pub fn node_yamux_streams(&self) -> usize {
        (self.receive_window / DEFAULT_CREDIT as usize).max(self.yamux_streams())
    }

    /// Proxied connections the gateway keeps open at once; with the control streams it never exceeds
    /// [`Self::yamux_streams`].
    pub fn data_slots(&self) -> usize {
        self.yamux_streams() - CONTROL_STREAMS
    }

    /// Value of the `x-rh-node-limits` header announcing these limits.
    pub fn header_value(&self) -> String {
        format!("streams={}", self.max_streams)
    }

    /// Limits from an `x-rh-node-limits` value; anything but a positive `streams=N` is `None` and the caller keeps
    /// the default.
    pub fn from_header_value(value: &str) -> Option<Self> {
        let streams: usize = value.trim().strip_prefix("streams=")?.trim().parse().ok()?;

        (streams > 0).then(|| Self::streams(streams))
    }
}

impl Default for SessionLimits {
    fn default() -> Self {
        Self {
            max_streams: MAX_STREAMS_PER_NODE,
            receive_window: MAX_TUNNEL_RECEIVE_WINDOW,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_value_parses_only_a_positive_stream_count() {
        assert_eq!(
            SessionLimits::from_header_value("streams=16"),
            Some(SessionLimits::streams(16))
        );
        assert_eq!(SessionLimits::streams(16).header_value(), "streams=16");

        for bad in ["streams=0", "streams=abc", "streams=-1", "streams=", "", "16"] {
            assert_eq!(SessionLimits::from_header_value(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn desktop_defaults_are_unchanged_and_window_covers_every_stream() {
        assert_eq!(SessionLimits::streams(256), SessionLimits::default());
        assert_eq!(SessionLimits::default().max_streams, 256);
        // A default session must not let yamux exceed 256: older nodes run exactly that.
        assert_eq!(SessionLimits::default().yamux_streams(), 256);
        assert_eq!(SessionLimits::default().data_slots(), 256 - CONTROL_STREAMS);
        assert_eq!(SessionLimits::streams(16).yamux_streams(), 16 + CONTROL_STREAMS);
        assert_eq!(SessionLimits::streams(16).data_slots(), 16);
        // The node's room for streams the gateway already let go of; a constrained node keeps its memory bound.
        assert_eq!(SessionLimits::default().node_yamux_streams(), 384);
        assert_eq!(SessionLimits::streams(16).node_yamux_streams(), 16 + CONTROL_STREAMS);
        assert_eq!(SessionLimits::default().receive_window, 96 * 1024 * 1024);
        assert_eq!(
            SessionLimits::streams(16).receive_window,
            (16 + CONTROL_STREAMS) * 256 * 1024
        );
        // yamux asserts the window covers every stream it may hold, control streams included.
        assert!(
            SessionLimits::default().receive_window
                >= (SessionLimits::default().max_streams + CONTROL_STREAMS) * 256 * 1024
        );
        // A node-supplied count above the default must neither raise buffering nor overflow.
        for huge in ["streams=4097", "streams=100000", "streams=18446744073709551615"] {
            assert_eq!(
                SessionLimits::from_header_value(huge),
                Some(SessionLimits::default()),
                "{huge}"
            );
        }
    }
}
