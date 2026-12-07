//! What a flow may reach through this node, decided by the node itself. The gateway checks the
//! same rules first, but the node never relies on that: an address is judged after resolution, whatever the gateway
//! said about the name.
//!
//! Foreign flows get the web: TCP 80 and 443, UDP 443 (QUIC), public addresses only. The owner's own flows may also
//! reach the private networks of this device's LAN, on any port, while the owner's flag is on. Loopback, link-local and
//! the rest of the forbidden addresses stay closed for everyone, whatever the flag says: it lends the owner the LAN,
//! never the device itself.

use std::net::IpAddr;

use rh_tunnel_protocol::{
    OpenError,
    net_policy::{DEFAULT_TCP_PORTS, DEFAULT_UDP_PORTS, is_forbidden_hostname, is_forbidden_ip, is_lan_private_ip},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Tcp,
    Udp,
}

impl Protocol {
    fn ports(self) -> &'static [u16] {
        match self {
            Self::Tcp => &DEFAULT_TCP_PORTS,
            Self::Udp => &DEFAULT_UDP_PORTS,
        }
    }
}

/// Whether a flow may reach the private networks: the owner's flag is on *and* the gateway marked the flow as the
/// owner's. Either alone is not enough, so an old gateway that sends no mark never opens the LAN.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Reach {
    local_network: bool,
}

impl Reach {
    pub const fn new(allow_local_network: bool, owner_flow: bool) -> Self {
        Self {
            local_network: allow_local_network && owner_flow,
        }
    }
}

/// The checks that need no lookup: a host name that names this machine or its network is refused, and so is a port no
/// address could make reachable (a name may resolve into the LAN only for a flow that can reach it).
pub fn precheck(protocol: Protocol, host: &str, port: u16, reach: Reach) -> Result<(), OpenError> {
    if is_forbidden_hostname(host) {
        return Err(OpenError::ForbiddenAddress);
    }

    let is_literal = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
        .is_ok();

    if !is_literal && !reach.local_network && !protocol.ports().contains(&port) {
        return Err(OpenError::ForbiddenPort);
    }

    Ok(())
}

/// Judges one address a name resolved to, or an IP literal.
pub fn admit(protocol: Protocol, ip: IpAddr, port: u16, reach: Reach) -> Result<(), OpenError> {
    if is_lan_private_ip(ip) {
        return if reach.local_network {
            Ok(())
        } else {
            Err(OpenError::ForbiddenAddress)
        };
    }

    if is_forbidden_ip(ip) {
        return Err(OpenError::ForbiddenAddress);
    }

    if !protocol.ports().contains(&port) {
        return Err(OpenError::ForbiddenPort);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWNER_WITH_FLAG: Reach = Reach { local_network: true };

    fn admitted(protocol: Protocol, ip: &str, port: u16, reach: Reach) -> Result<(), OpenError> {
        admit(protocol, ip.parse().unwrap(), port, reach)
    }

    /// A port outside the web ports reaches no foreign flow, on either protocol.
    #[test]
    fn foreign_flows_get_the_web_ports_only() {
        let foreign = Reach::new(true, false);

        for (protocol, port, allowed) in [
            (Protocol::Tcp, 80, true),
            (Protocol::Tcp, 443, true),
            (Protocol::Tcp, 5000, false),
            (Protocol::Udp, 443, true),
            (Protocol::Udp, 80, false),
            (Protocol::Udp, 53, false),
            (Protocol::Udp, 5000, false),
        ] {
            assert_eq!(
                admitted(protocol, "93.184.216.34", port, foreign).is_ok(),
                allowed,
                "{protocol:?} {port}"
            );
        }
    }

    /// Private networks need the flag and the owner mark together.
    #[test]
    fn the_lan_needs_both_the_flag_and_the_owner_mark() {
        assert_eq!(admitted(Protocol::Tcp, "192.168.31.1", 8080, OWNER_WITH_FLAG), Ok(()));
        assert_eq!(
            admitted(Protocol::Udp, "10.0.0.7", 5000, OWNER_WITH_FLAG),
            Ok(()),
            "any port, both protocols"
        );

        for reach in [
            Reach::new(true, false),
            Reach::new(false, true),
            Reach::new(false, false),
        ] {
            assert_eq!(
                admitted(Protocol::Tcp, "192.168.31.1", 8080, reach),
                Err(OpenError::ForbiddenAddress),
                "{reach:?}"
            );
        }
    }

    /// Nothing opens the loopback, not even the owner with the flag on.
    #[test]
    fn loopback_and_the_rest_stay_closed_for_the_owner_too() {
        for ip in [
            "127.0.0.1",
            "::1",
            "169.254.169.254",
            "0.0.0.0",
            "100.64.0.1",
            "fe80::1",
            "fd00::1",
        ] {
            assert_eq!(
                admitted(Protocol::Tcp, ip, 443, OWNER_WITH_FLAG),
                Err(OpenError::ForbiddenAddress),
                "{ip}"
            );
        }

        for host in ["localhost", "router.local", "db.internal"] {
            assert_eq!(
                precheck(Protocol::Tcp, host, 443, OWNER_WITH_FLAG),
                Err(OpenError::ForbiddenAddress),
                "{host}"
            );
        }
    }

    #[test]
    fn a_name_on_a_foreign_port_is_refused_before_any_lookup_unless_the_flow_may_reach_the_lan() {
        assert_eq!(
            precheck(Protocol::Tcp, "example.com", 22, Reach::default()),
            Err(OpenError::ForbiddenPort)
        );
        assert_eq!(precheck(Protocol::Tcp, "nas.example.com", 22, OWNER_WITH_FLAG), Ok(()));
        assert_eq!(precheck(Protocol::Tcp, "example.com", 443, Reach::default()), Ok(()));
    }
}
