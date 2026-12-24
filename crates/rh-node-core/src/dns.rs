//! Name resolution of the node: DNS over HTTPS to 1.1.1.1, then 8.8.8.8, answers kept for their TTL. The
//! system resolver is only a stopgap while neither answers, and DoH is tried again after [`DOH_RETRY_AFTER`].
//!
//! The answers are not judged here: whoever resolves a name checks every address (private, loopback and the rest of
//! `is_forbidden_ip`) after the lookup, whichever resolver gave it. Names are never logged.

use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{Arc, Mutex, OnceLock, PoisonError},
    time::{Duration, Instant},
};

use futures::future::BoxFuture;

pub const DOH_SERVERS: [&str; 2] = ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"];
pub const DOH_TIMEOUT: Duration = Duration::from_secs(3);
/// After both DoH servers failed, every lookup goes to the system resolver for this long.
pub const DOH_RETRY_AFTER: Duration = Duration::from_secs(60);
pub const DNS_CACHE_MIN_TTL: Duration = Duration::from_secs(30);
pub const DNS_CACHE_MAX_TTL: Duration = Duration::from_secs(3600);
pub const DNS_CACHE_MAX_ENTRIES: usize = 1024;

/// Ceilings on lookups that leave the node (a cache hit is free), so a flood of distinct names cannot turn the node
/// into a DNS amplifier or exhaust the DoH servers. An ordinary browser needs up to ~19 new destinations a minute, a
/// busy page opens them in a burst: an association gets a burst of 20 and 5 a second after it, the node 60 and 30.
pub const DNS_NODE_LOOKUPS_PER_SECOND: u32 = 30;
pub const DNS_NODE_LOOKUPS_BURST: u32 = 60;
pub const DNS_ASSOCIATION_LOOKUPS_PER_SECOND: u32 = 5;
pub const DNS_ASSOCIATION_LOOKUPS_BURST: u32 = 20;

const DOH_CONTENT_TYPE: &str = "application/dns-message";
const DOH_MAX_RESPONSE_BYTES: usize = 64 * 1024;
/// The DoH servers answered that they cannot resolve this name (`SERVFAIL` and the like): they are up.
const NAME_FAILURE: io::ErrorKind = io::ErrorKind::InvalidData;

/// The addresses of a name and how long the resolver says they hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answers {
    pub addresses: Vec<IpAddr>,
    pub ttl: Duration,
}

/// A token bucket of lookups: `burst` at once, refilled at `per_second`.
pub struct DnsBudget {
    per_second: f64,
    burst: f64,
    state: Mutex<(f64, Instant)>,
}

impl DnsBudget {
    pub fn new(per_second: u32, burst: u32) -> Self {
        Self {
            per_second: f64::from(per_second),
            burst: f64::from(burst),
            state: Mutex::new((f64::from(burst), Instant::now())),
        }
    }

    /// The ceiling of one UDP association.
    pub fn association() -> Self {
        Self::new(DNS_ASSOCIATION_LOOKUPS_PER_SECOND, DNS_ASSOCIATION_LOOKUPS_BURST)
    }

    fn take(&self) -> bool {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        let refilled = state.0 + now.saturating_duration_since(state.1).as_secs_f64() * self.per_second;

        *state = (refilled.min(self.burst), now);

        if state.0 < 1.0 {
            return false;
        }

        state.0 -= 1.0;

        true
    }
}

type Lookup = Arc<dyn Fn(String) -> BoxFuture<'static, io::Result<Answers>> + Send + Sync>;

struct Cached {
    addresses: Vec<IpAddr>,
    expires: Instant,
}

pub struct Resolver {
    doh: Lookup,
    system: Lookup,
    retry_after: Duration,
    cache: Mutex<HashMap<String, Cached>>,
    node_budget: DnsBudget,
    /// While set and in the future, DoH is not asked.
    doh_down_until: Mutex<Option<Instant>>,
}

/// The resolver every relay of this process shares, so its cache is shared too.
pub fn shared() -> &'static Resolver {
    static SHARED: OnceLock<Resolver> = OnceLock::new();

    SHARED.get_or_init(Resolver::new)
}

impl Resolver {
    pub fn new() -> Self {
        let client = reqwest::Client::builder()
            .timeout(DOH_TIMEOUT)
            .no_proxy()
            .build()
            .expect("the DoH client builds with its fixed settings");

        Self::with_lookups(
            Arc::new(move |host| {
                let client = client.clone();

                Box::pin(async move { doh_lookup(&client, &host).await })
            }),
            Arc::new(|host| Box::pin(async move { system_lookup(&host).await })),
            DOH_RETRY_AFTER,
        )
    }

    /// A resolver over chosen lookups (a test that has no network).
    pub fn with_lookups(doh: Lookup, system: Lookup, retry_after: Duration) -> Self {
        Self {
            doh,
            system,
            retry_after,
            cache: Mutex::default(),
            node_budget: DnsBudget::new(DNS_NODE_LOOKUPS_PER_SECOND, DNS_NODE_LOOKUPS_BURST),
            doh_down_until: Mutex::default(),
        }
    }

    /// The same resolver under another node-wide ceiling (a test).
    pub fn with_node_budget(self, node_budget: DnsBudget) -> Self {
        Self { node_budget, ..self }
    }

    /// The addresses of `host`. Empty when the name has none; an error when no resolver could be asked or when a
    /// ceiling (the node's, and the association's when one is given) forbids another lookup. A cached answer is not
    /// counted against either.
    pub async fn lookup(&self, host: &str, association: Option<&DnsBudget>) -> io::Result<Vec<IpAddr>> {
        let key = host.to_ascii_lowercase();

        if let Some(cached) = self.cached(&key) {
            return Ok(cached);
        }

        // The association is asked first, so one that floods does not spend what the others of the node share.
        if !association.is_none_or(DnsBudget::take) || !self.node_budget.take() {
            return Err(io::Error::new(io::ErrorKind::QuotaExceeded, "too many DNS lookups"));
        }

        if self.doh_is_up() {
            match (self.doh)(key.clone()).await {
                Ok(answers) => return Ok(self.keep(key, answers)),
                // One broken domain must not send the names of everyone else to the system resolver.
                Err(error) if error.kind() == NAME_FAILURE => {}
                Err(error) => {
                    tracing::debug!(%error, "DoH failed; the system resolver answers for a while");
                    *self.doh_down_until.lock().unwrap_or_else(PoisonError::into_inner) =
                        Some(Instant::now() + self.retry_after);
                }
            }
        }

        let answers = (self.system)(key.clone()).await?;

        Ok(self.keep(key, answers))
    }

    fn doh_is_up(&self) -> bool {
        self.doh_down_until
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_none_or(|until| Instant::now() >= until)
    }

    fn cached(&self, key: &str) -> Option<Vec<IpAddr>> {
        let cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);

        cache
            .get(key)
            .filter(|cached| Instant::now() < cached.expires)
            .map(|cached| cached.addresses.clone())
    }

    fn keep(&self, key: String, answers: Answers) -> Vec<IpAddr> {
        let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();

        if cache.len() >= DNS_CACHE_MAX_ENTRIES {
            cache.retain(|_, cached| cached.expires > now);
        }

        if cache.len() < DNS_CACHE_MAX_ENTRIES {
            cache.insert(
                key,
                Cached {
                    addresses: answers.addresses.clone(),
                    expires: now + answers.ttl.clamp(DNS_CACHE_MIN_TTL, DNS_CACHE_MAX_TTL),
                },
            );
        }

        answers.addresses
    }
}

impl Default for Resolver {
    fn default() -> Self {
        Self::new()
    }
}

async fn system_lookup(host: &str) -> io::Result<Answers> {
    let addresses = tokio::net::lookup_host((host, 0))
        .await?
        .map(|address| address.ip())
        .collect();

    Ok(Answers {
        addresses,
        ttl: DNS_CACHE_MIN_TTL,
    })
}

/// Asks the DoH servers in turn for A and AAAA; the first that answers wins.
async fn doh_lookup(client: &reqwest::Client, host: &str) -> io::Result<Answers> {
    let (Some(a), Some(aaaa)) = (wire::query(host, wire::TYPE_A), wire::query(host, wire::TYPE_AAAA)) else {
        // Not a name DNS can carry: it has no addresses, and no server is to blame for that.
        return Ok(Answers {
            addresses: Vec::new(),
            ttl: DNS_CACHE_MIN_TTL,
        });
    };
    let mut last = io::Error::other("no DoH server is configured");

    for server in DOH_SERVERS {
        let (a, aaaa) = tokio::join!(post(client, server, &a), post(client, server, &aaaa));

        match a {
            // IPv6 is a bonus: a server that answers A is up even when its AAAA failed.
            Ok(a) => return Ok(wire::merge(a, aaaa.ok())),
            // One server that answered is enough to know that DoH works.
            Err(error) if last.kind() != NAME_FAILURE => last = error,
            Err(_) => {}
        }
    }

    Err(last)
}

async fn post(client: &reqwest::Client, server: &str, query: &[u8]) -> io::Result<Answers> {
    let response = client
        .post(server)
        .header("content-type", DOH_CONTENT_TYPE)
        .header("accept", DOH_CONTENT_TYPE)
        .body(query.to_vec())
        .send()
        .await
        .map_err(io::Error::other)?
        .error_for_status()
        .map_err(io::Error::other)?;

    if response
        .content_length()
        .is_some_and(|length| length > DOH_MAX_RESPONSE_BYTES as u64)
    {
        return Err(io::Error::other("DoH answer is too large"));
    }

    let body = response.bytes().await.map_err(io::Error::other)?;

    if wire::is_failure(&body) {
        return Err(io::Error::new(NAME_FAILURE, "the DoH server cannot resolve the name"));
    }

    wire::answers(&body).ok_or_else(|| io::Error::other("unreadable DoH answer"))
}

/// The little of RFC 1035 a DoH client needs: one question out, address records in.
mod wire {
    use super::*;

    pub const TYPE_A: u16 = 1;
    pub const TYPE_AAAA: u16 = 28;
    const CLASS_IN: u16 = 1;
    const FLAG_RECURSION_DESIRED: u16 = 0x0100;
    const RCODE_MASK: u16 = 0x000f;
    const RCODE_NXDOMAIN: u16 = 3;
    const HEADER_BYTES: usize = 12;
    const MAX_LABEL_BYTES: usize = 63;
    const MAX_NAME_BYTES: usize = 253;
    const POINTER_MASK: u8 = 0xc0;

    /// A query for `host`; `None` when it is not a valid ASCII name.
    pub fn query(host: &str, record_type: u16) -> Option<Vec<u8>> {
        let name = host.trim_end_matches('.');

        if name.is_empty() || name.len() > MAX_NAME_BYTES || !name.is_ascii() {
            return None;
        }

        // The id is zero: RFC 8484 asks for it, so that identical queries can share a cache.
        let mut packet = vec![0, 0];

        packet.extend_from_slice(&FLAG_RECURSION_DESIRED.to_be_bytes());
        packet.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);

        for label in name.split('.') {
            if label.is_empty() || label.len() > MAX_LABEL_BYTES {
                return None;
            }

            packet.push(label.len() as u8);
            packet.extend_from_slice(label.as_bytes());
        }

        packet.push(0);
        packet.extend_from_slice(&record_type.to_be_bytes());
        packet.extend_from_slice(&CLASS_IN.to_be_bytes());

        Some(packet)
    }

    /// A response whose code is neither success nor "no such name".
    pub fn is_failure(packet: &[u8]) -> bool {
        packet.len() >= HEADER_BYTES
            && !matches!(
                u16::from_be_bytes([packet[2], packet[3]]) & RCODE_MASK,
                0 | RCODE_NXDOMAIN
            )
    }

    /// The addresses of a response and the lowest TTL among them; no addresses for a name that does not exist.
    pub fn answers(packet: &[u8]) -> Option<Answers> {
        let flags = u16::from_be_bytes(packet.get(2..4)?.try_into().ok()?);
        let questions = u16::from_be_bytes(packet.get(4..6)?.try_into().ok()?);
        let records = u16::from_be_bytes(packet.get(6..8)?.try_into().ok()?);
        let mut offset = HEADER_BYTES;
        let none = Answers {
            addresses: Vec::new(),
            ttl: DNS_CACHE_MIN_TTL,
        };

        match flags & RCODE_MASK {
            0 => {}
            RCODE_NXDOMAIN => return Some(none),
            _ => return None,
        }

        for _ in 0..questions {
            offset = skip_name(packet, offset)? + 4;
        }

        let mut addresses = Vec::new();
        let mut ttl = DNS_CACHE_MAX_TTL;

        for _ in 0..records {
            offset = skip_name(packet, offset)?;

            let header = packet.get(offset..offset + 10)?;
            let record_type = u16::from_be_bytes([header[0], header[1]]);
            let record_ttl = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
            let length = usize::from(u16::from_be_bytes([header[8], header[9]]));
            let data = packet.get(offset + 10..offset + 10 + length)?;

            offset += 10 + length;

            match (record_type, data.len()) {
                (TYPE_A, 4) => addresses.push(IpAddr::V4(Ipv4Addr::new(data[0], data[1], data[2], data[3]))),
                (TYPE_AAAA, 16) => addresses.push(IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(data).ok()?))),
                _ => continue,
            }

            ttl = ttl.min(Duration::from_secs(u64::from(record_ttl)));
        }

        Some(if addresses.is_empty() {
            none
        } else {
            Answers { addresses, ttl }
        })
    }

    pub fn merge(first: Answers, second: Option<Answers>) -> Answers {
        let Some(second) = second else {
            return first;
        };

        match (first.addresses.is_empty(), second.addresses.is_empty()) {
            (_, true) => first,
            (true, false) => second,
            (false, false) => Answers {
                addresses: first.addresses.into_iter().chain(second.addresses).collect(),
                ttl: first.ttl.min(second.ttl),
            },
        }
    }

    /// The offset after the (possibly compressed) name at `offset`.
    fn skip_name(packet: &[u8], mut offset: usize) -> Option<usize> {
        loop {
            let length = *packet.get(offset)?;

            if length & POINTER_MASK == POINTER_MASK {
                return Some(offset + 2);
            }

            if length == 0 {
                return Some(offset + 1);
            }

            offset += 1 + usize::from(length);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    const SHORT_RETRY: Duration = Duration::from_millis(80);

    fn answering(addresses: &[&str], calls: &Arc<AtomicUsize>) -> Lookup {
        let addresses: Vec<IpAddr> = addresses.iter().map(|address| address.parse().unwrap()).collect();
        let calls = calls.clone();

        Arc::new(move |_| {
            calls.fetch_add(1, Ordering::SeqCst);

            let addresses = addresses.clone();

            Box::pin(async move {
                Ok(Answers {
                    addresses,
                    ttl: DNS_CACHE_MIN_TTL,
                })
            })
        })
    }

    fn failing(calls: &Arc<AtomicUsize>) -> Lookup {
        let calls = calls.clone();

        Arc::new(move |_| {
            calls.fetch_add(1, Ordering::SeqCst);

            Box::pin(async { Err(io::Error::other("unreachable")) })
        })
    }

    /// With DoH down the system resolver answers, DoH is left alone for a while and then tried again.
    #[tokio::test]
    async fn when_doh_is_down_the_system_resolver_answers_and_doh_is_retried_later() {
        let (doh_calls, system_calls) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let resolver = Resolver::with_lookups(
            failing(&doh_calls),
            answering(&["93.184.216.34"], &system_calls),
            SHORT_RETRY,
        );

        assert_eq!(
            resolver.lookup("a.example", None).await.unwrap(),
            ["93.184.216.34".parse::<IpAddr>().unwrap()]
        );
        resolver.lookup("b.example", None).await.unwrap();
        resolver.lookup("c.example", None).await.unwrap();

        assert_eq!(
            doh_calls.load(Ordering::SeqCst),
            1,
            "DoH is not hammered while it is down"
        );
        assert_eq!(system_calls.load(Ordering::SeqCst), 3);

        tokio::time::sleep(SHORT_RETRY * 2).await;
        resolver.lookup("d.example", None).await.unwrap();

        assert_eq!(
            doh_calls.load(Ordering::SeqCst),
            2,
            "DoH is tried again after the pause"
        );
    }

    /// A domain with broken name servers says nothing about DoH: the next name still goes there.
    #[tokio::test]
    async fn a_name_the_doh_servers_cannot_resolve_does_not_switch_doh_off() {
        let (doh_calls, system_calls) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let calls = doh_calls.clone();
        let resolver = Resolver::with_lookups(
            Arc::new(move |_| {
                calls.fetch_add(1, Ordering::SeqCst);

                Box::pin(async { Err(io::Error::new(NAME_FAILURE, "SERVFAIL")) })
            }),
            answering(&["93.184.216.34"], &system_calls),
            Duration::from_secs(60),
        );

        resolver.lookup("broken.example", None).await.unwrap();
        resolver.lookup("other.example", None).await.unwrap();

        assert_eq!(doh_calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn answers_are_kept_for_their_ttl_and_a_working_doh_never_reaches_the_system_resolver() {
        let (doh_calls, system_calls) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let resolver = Resolver::with_lookups(answering(&["1.2.3.4"], &doh_calls), failing(&system_calls), SHORT_RETRY);

        resolver.lookup("Cached.Example", None).await.unwrap();
        resolver.lookup("cached.example", None).await.unwrap();

        assert_eq!(
            (doh_calls.load(Ordering::SeqCst), system_calls.load(Ordering::SeqCst)),
            (1, 0)
        );
    }

    /// Over a ceiling a name is refused without asking any resolver; an answer from the cache is free, and the
    /// ceiling of one association leaves the others of the node their lookups.
    #[tokio::test]
    async fn lookups_over_a_ceiling_never_reach_the_resolver_and_cached_answers_are_free() {
        let calls = Arc::new(AtomicUsize::new(0));
        let resolver = Resolver::with_lookups(answering(&["1.2.3.4"], &calls), failing(&Arc::default()), SHORT_RETRY)
            .with_node_budget(DnsBudget::new(1, 5));
        let (busy, quiet) = (DnsBudget::new(1, 3), DnsBudget::new(1, 3));

        for name in ["a.example", "b.example", "c.example"] {
            resolver.lookup(name, Some(&busy)).await.unwrap();
        }

        let refused = resolver.lookup("d.example", Some(&busy)).await.unwrap_err();

        assert_eq!(refused.kind(), io::ErrorKind::QuotaExceeded);
        assert_eq!(calls.load(Ordering::SeqCst), 3, "the refused lookup asked nobody");

        // Cached names are not counted: the busy association still gets them.
        resolver.lookup("a.example", Some(&busy)).await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 3);

        // Another association has its own ceiling, until the node's is spent too (3 + 2 of 5).
        resolver.lookup("e.example", Some(&quiet)).await.unwrap();
        resolver.lookup("f.example", Some(&quiet)).await.unwrap();
        assert!(resolver.lookup("g.example", Some(&quiet)).await.is_err());
        assert!(
            resolver.lookup("g.example", None).await.is_err(),
            "the node ceiling holds for everyone"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 5);
    }

    #[test]
    fn queries_and_answers_follow_rfc_1035() {
        let query = wire::query("example.com", wire::TYPE_A).unwrap();

        assert_eq!(&query[..4], [0, 0, 1, 0], "id zero, recursion desired");
        assert_eq!(&query[12..], b"\x07example\x03com\x00\x00\x01\x00\x01");
        assert!(wire::query("bad..name", wire::TYPE_A).is_none());
        assert!(wire::query("münchen.de", wire::TYPE_A).is_none());

        // The answer of a server: the question, then one A record whose name is a pointer to the question.
        let mut response = vec![0, 0, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];

        response.extend_from_slice(&query[12..]);
        response.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0x01, 0x2c, 0, 4, 93, 184, 216, 34]);

        assert_eq!(
            wire::answers(&response).unwrap(),
            Answers {
                addresses: vec!["93.184.216.34".parse().unwrap()],
                ttl: Duration::from_secs(300),
            }
        );

        // NXDOMAIN is an answer (no addresses); SERVFAIL is not.
        response[3] = 0x83;
        assert!(wire::answers(&response).unwrap().addresses.is_empty());
        assert!(!wire::is_failure(&response));
        response[3] = 0x82;
        assert!(wire::answers(&response).is_none());
        assert!(wire::is_failure(&response));
        assert!(wire::answers(&response[..9]).is_none());
    }
}
