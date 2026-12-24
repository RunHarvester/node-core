//! Addresses a node must never reach on behalf of someone else.
//!
//! Both the gateway and the node enforce this independently. The node checks every address *after* DNS
//! resolution, because a public name can resolve into the participant's home network.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// IPv4 networks that are private, local, reserved or otherwise not the public internet.
const FORBIDDEN_V4: &[(Ipv4Addr, u8)] = &[
    (Ipv4Addr::new(0, 0, 0, 0), 8),
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(100, 64, 0, 0), 10),
    (Ipv4Addr::new(127, 0, 0, 0), 8),
    (Ipv4Addr::new(169, 254, 0, 0), 16),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 0, 0, 0), 24),
    (Ipv4Addr::new(192, 0, 2, 0), 24),
    (Ipv4Addr::new(192, 88, 99, 0), 24),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
    (Ipv4Addr::new(198, 18, 0, 0), 15),
    (Ipv4Addr::new(198, 51, 100, 0), 24),
    (Ipv4Addr::new(203, 0, 113, 0), 24),
    (Ipv4Addr::new(224, 0, 0, 0), 4),
    (Ipv4Addr::new(240, 0, 0, 0), 4),
];

/// IPv6 networks outside the global unicast internet. That is `2000::/3` alone, so the rest is closed as a whole: a
/// list of the known special ranges missed forms that a network translates to IPv4 (local-use NAT64, SIIT).
const FORBIDDEN_V6: &[(Ipv6Addr, u8)] = &[
    // `::`, `::1`, IPv4-compatible, IPv4-translated `::ffff:0:0:0/96`, NAT64 `64:ff9b::/96` and `64:ff9b:1::/48`.
    (Ipv6Addr::UNSPECIFIED, 3),
    (Ipv6Addr::new(0x4000, 0, 0, 0, 0, 0, 0, 0), 2),
    // Unique local, link-local, the old site-local `fec0::/10` and multicast.
    (Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0), 1),
    // IETF protocol assignments, no websites. Teredo `2001::/32` is here: the client's IPv4 address is obfuscated and
    // the relay can reach anything.
    (Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 23),
    (Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 32),
    (Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0), 20),
];

/// The private networks of a home or office LAN. Only the node owner's own flows may reach them, and only while
/// the owner's local-network flag is on; everything else of [`is_forbidden_ip`] (loopback included) stays closed.
const LAN_PRIVATE_V4: &[(Ipv4Addr, u8)] = &[
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
];

/// Ports of foreign flows through a node: web TCP, and QUIC for UDP. Anything else (mail, SSH, ...) from someone
/// else's job would come out of the owner's IP.
pub const DEFAULT_TCP_PORTS: [u16; 2] = [80, 443];
pub const DEFAULT_UDP_PORTS: [u16; 1] = [443];

/// First segment of 6to4 addresses (`2002::/16`); the next two segments are the IPv4 address they route to.
const SIX_TO_FOUR_SEGMENT: u16 = 0x2002;

pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_v4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped().or_else(|| six_to_four_v4(v6)) {
            Some(v4) => is_forbidden_v4(v4),
            None => FORBIDDEN_V6
                .iter()
                .any(|(network, prefix)| in_v6(v6, *network, *prefix)),
        },
    }
}

/// Whether `ip` is in a private LAN network (an IPv4-mapped IPv6 address counts as its IPv4 form).
pub fn is_lan_private_ip(ip: IpAddr) -> bool {
    let v4 = match ip {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => v4,
            None => return false,
        },
    };

    LAN_PRIVATE_V4
        .iter()
        .any(|(network, prefix)| in_v4(v4, *network, *prefix))
}

/// [`is_lan_private_ip`] for a host written as an IP literal (brackets allowed); a name is never one.
pub fn is_lan_private_literal(host: &str) -> bool {
    host.trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
        .is_ok_and(is_lan_private_ip)
}

fn six_to_four_v4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let [first, high, low, ..] = ip.segments();

    (first == SIX_TO_FOUR_SEGMENT).then(|| Ipv4Addr::from((u32::from(high) << 16) | u32::from(low)))
}

/// Which pair of URL schemes a connection uses: the TLS one and its plain-text counterpart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Http,
    WebSocket,
}

impl Transport {
    fn schemes(self) -> (&'static str, &'static str) {
        match self {
            Self::Http => ("https", "http"),
            Self::WebSocket => ("wss", "ws"),
        }
    }
}

/// Whether the node may send credentials to `url`: TLS always, plain text only to this machine (local tests), and
/// with `dev-insecure` also to private LAN addresses.
pub fn is_secure_url(url: &str, transport: Transport) -> bool {
    let (secure, plain) = transport.schemes();

    match url::Url::parse(url) {
        Ok(url) if url.scheme() == secure => true,
        Ok(url) if url.scheme() == plain => is_loopback_host(&url) || is_dev_lan_host(&url),
        _ => false,
    }
}

fn is_loopback_host(url: &url::Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(name)) => name.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

#[cfg(feature = "dev-insecure")]
fn is_dev_lan_host(url: &url::Url) -> bool {
    matches!(url.host(), Some(url::Host::Ipv4(ip)) if ip.is_private())
}

#[cfg(not(feature = "dev-insecure"))]
fn is_dev_lan_host(_: &url::Url) -> bool {
    false
}

/// Host names that name the local machine or network without DNS.
pub fn is_forbidden_hostname(host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();

    host == "localhost" || host.ends_with(".localhost") || host.ends_with(".local") || host.ends_with(".internal")
}

/// A forbidden address, a host that names the local network, or a "name" that only some resolvers read as an address
/// (`127.1`, `2130706433`, `0x7f.1`): no domain has a numeric last label, so such a host is refused outright.
pub fn is_forbidden_target(host: &str) -> bool {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return is_forbidden_ip(ip);
    }

    is_forbidden_hostname(host) || has_numeric_last_label(host)
}

fn has_numeric_last_label(host: &str) -> bool {
    let last = host.trim_end_matches('.').rsplit('.').next().unwrap_or_default();
    // `0x` alone counts: a resolver that reads hexadecimal reads it as zero.
    let hex = last.strip_prefix("0x").or_else(|| last.strip_prefix("0X"));

    (!last.is_empty() && last.bytes().all(|byte| byte.is_ascii_digit()))
        || hex.is_some_and(|digits| digits.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

fn is_forbidden_v4(ip: Ipv4Addr) -> bool {
    FORBIDDEN_V4
        .iter()
        .any(|(network, prefix)| in_v4(ip, *network, *prefix))
}

fn in_v4(ip: Ipv4Addr, network: Ipv4Addr, prefix: u8) -> bool {
    let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };

    u32::from(ip) & mask == u32::from(network) & mask
}

fn in_v6(ip: Ipv6Addr, network: Ipv6Addr, prefix: u8) -> bool {
    let mask = if prefix == 0 { 0 } else { u128::MAX << (128 - prefix) };

    u128::from(ip) & mask == u128::from(network) & mask
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_private_local_and_link_local_ranges() {
        for ip in [
            "127.0.0.1",
            "10.0.0.5",
            "172.31.255.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fe80::1",
            "fd00::1",
            "fec0::1",
            "ff02::1",
            "::ffff:192.168.1.1",
            "2001:db8::1",
            "3fff::1",
            "5f00::1",
        ] {
            assert!(is_forbidden_ip(ip.parse().unwrap()), "{ip} must be forbidden");
        }
    }

    #[test]
    fn blocks_ipv6_forms_that_embed_or_tunnel_ipv4() {
        for ip in [
            "2002:c0a8:0101::1",
            "2002:7f00:0001::",
            "2002:0a00:0001:1::5",
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",
            "::192.168.1.1",
            "::8.8.8.8",
            "::ffff:0:192.168.1.1",
            "64:ff9b::192.168.1.1",
            "64:ff9b:1::192.168.1.1",
            "64:ff9b:1:fffe::7f00:1",
        ] {
            assert!(is_forbidden_ip(ip.parse().unwrap()), "{ip} must be forbidden");
        }

        assert!(
            !is_forbidden_ip("2002:0808:0808::1".parse().unwrap()),
            "6to4 of a public IPv4 is allowed"
        );
    }

    #[test]
    fn plain_text_urls_are_secure_only_on_loopback() {
        assert!(is_secure_url("wss://gw.example.com/v1/tunnel", Transport::WebSocket));
        assert!(is_secure_url("ws://127.0.0.1:9000", Transport::WebSocket));
        assert!(is_secure_url("http://[::1]:8080/api", Transport::Http));
        assert!(is_secure_url("http://localhost:8080", Transport::Http));
        assert!(is_secure_url("https://api.example.com", Transport::Http));

        assert!(!is_secure_url("ws://gw.example.com", Transport::WebSocket));
        assert!(!is_secure_url("http://api.example.com", Transport::Http));
        assert!(!is_secure_url("http://127.0.0.1.example.com", Transport::Http));
        assert!(!is_secure_url("https://gw.example.com", Transport::WebSocket));
        assert!(!is_secure_url("not a url", Transport::Http));
    }

    #[test]
    fn private_lan_plain_text_needs_dev_insecure() {
        let lan = |ip: &str| is_secure_url(&format!("ws://{ip}:8080"), Transport::WebSocket);

        for ip in ["192.168.1.10", "10.1.2.3", "172.16.0.1", "172.31.255.255"] {
            assert_eq!(lan(ip), cfg!(feature = "dev-insecure"), "{ip}");
        }

        for ip in ["8.8.8.8", "172.32.0.1", "169.254.1.1"] {
            assert!(!lan(ip), "{ip} is never allowed over plain text");
        }

        assert!(!is_secure_url("http://192.168.1.10.example.com", Transport::Http));
    }

    #[test]
    fn the_lan_networks_are_only_the_three_private_ranges() {
        for ip in [
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.31.1",
            "::ffff:192.168.1.1",
        ] {
            assert!(is_lan_private_literal(ip), "{ip}");
        }

        // Loopback, link-local, CGNAT and public stay closed; a name is never a literal.
        for host in [
            "127.0.0.1",
            "::1",
            "169.254.1.1",
            "100.64.0.1",
            "172.32.0.1",
            "8.8.8.8",
            "localhost",
            "[::1]",
        ] {
            assert!(!is_lan_private_literal(host), "{host}");
        }
    }

    #[test]
    fn allows_public_addresses() {
        for ip in [
            "8.8.8.8",
            "1.1.1.1",
            "172.32.0.1",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "2a00:1450:4001:81b::200e",
            "3ffe::1",
            "::ffff:8.8.8.8",
        ] {
            assert!(!is_forbidden_ip(ip.parse().unwrap()), "{ip} must be allowed");
        }
    }

    #[test]
    fn blocks_local_hostnames() {
        assert!(is_forbidden_hostname("localhost"));
        assert!(is_forbidden_hostname("Router.LOCAL."));
        assert!(!is_forbidden_hostname("example.com"));
    }

    #[test]
    fn hosts_that_only_look_like_names_are_forbidden_targets() {
        for host in [
            "127.1",
            "2130706433",
            "0x7f.1",
            "1.0x",
            "10.0.0.1",
            "::1",
            "localhost",
            "a.localhost",
            "db.internal",
        ] {
            assert!(is_forbidden_target(host), "{host}");
        }

        for host in ["example.com", "1.example.com", "93.184.216.34", "xn--80ak6aa92e.com"] {
            assert!(!is_forbidden_target(host), "{host}");
        }
    }
}
