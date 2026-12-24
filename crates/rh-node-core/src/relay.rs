//! Serves one gateway-opened stream: checks the target, connects, and pipes bytes with limits and counters.
//!
//! Privacy: the target host and its addresses are used for the connection only. They are never logged,
//! counted or published; refusals are logged by error kind alone.

use std::{
    collections::{HashMap, HashSet},
    future::Future,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, future};
use rh_tunnel_protocol::{
    OpenError, OpenRequest, OpenResponse, RELAY_BUFFER_BYTES,
    net_policy::DEFAULT_UDP_PORTS,
    open::write_frame,
    udp::{Datagram, MAX_PAYLOAD_BYTES, read_datagram, write_datagram},
};
use tokio::net::{TcpStream, UdpSocket};
use tokio_util::{compat::TokioAsyncReadCompatExt, sync::CancellationToken};

use crate::{
    access::{Protocol, Reach, admit, precheck},
    datagram_cap::DatagramCap,
    dns::{self, DnsBudget, Resolver},
    gate::Gate,
    stats::{Direction, Traffic},
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a relayed connection may stay silent once one side has finished. The gateway's end being gone looks the same
/// as a half-close, so a website that ignores the end would otherwise hold the stream, one of the tunnel's few, forever.
const HALF_CLOSED_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// How long a website may take to accept one buffer; while a write waits, nobody notices that the gateway's end is gone.
const TARGET_WRITE_TIMEOUT: Duration = Duration::from_secs(5 * 60);
/// Destinations a UDP association has sent to: only these may answer, so the open socket is no door for strangers.
const MAX_UDP_PEERS: usize = 1024;
/// Resolved destinations an association remembers, so a stream of datagrams to one name looks it up once.
const MAX_UDP_RESOLVED: usize = 256;

#[derive(Clone)]
pub struct Relay {
    pub gate: Arc<Gate>,
    pub traffic: Arc<Traffic>,
}

impl Relay {
    pub async fn serve_open<S>(&self, mut stream: S, request: OpenRequest)
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut probe = [0u8; 1];
        let target = match self.gate.current() {
            Some(_) => Err(OpenError::Unavailable),
            None => tokio::select! {
                target = connect_target(dns::shared(), &request, self.reach(request.owner)) => target,
                // The gateway sends nothing until it has the answer, so a read that ends means it gave up (open timeout,
                // client gone): the stream is let go now instead of counting against the tunnel for the whole connect.
                _ = stream.read(&mut probe) => return,
            },
        };

        self.serve_target(stream, target).await;
    }

    /// What a flow may reach: the private networks only for the owner's own flow, and only while the flag is on.
    fn reach(&self, owner_flow: bool) -> Reach {
        Reach::new(self.gate.owner_policy().allow_local_network, owner_flow)
    }

    /// A UDP association: datagrams the gateway sends are resolved and sent on from one socket, the answers of
    /// the destinations they were sent to come back the same way. The address rules of TCP apply, checked here after
    /// resolution, with the UDP ports; a datagram that breaks them is dropped, as UDP does. `owner` is the gateway's
    /// mark of the owner's own flow.
    pub async fn serve_udp<S>(&self, stream: S, owner: bool)
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let budget = Arc::new(DnsBudget::association());

        self.serve_udp_with(stream, |host, port| {
            let budget = budget.clone();

            async move { self.resolve_datagram(owner, &host, port, &budget).await }
        })
        .await;
    }

    /// The destination of one datagram of an association. The owner's switch is read now, not when the association
    /// began: a LAN address stops being reachable the moment the flag goes off, in an association already open.
    async fn resolve_datagram(
        &self,
        owner: bool,
        host: &str,
        port: u16,
        budget: &DnsBudget,
    ) -> Result<SocketAddr, OpenError> {
        resolve_udp_target(dns::shared(), host, port, self.reach(owner), budget).await
    }

    /// [`Self::serve_udp`] with the resolution of a destination chosen by the caller (a test that has no public host).
    pub async fn serve_udp_with<S, R, F>(&self, mut stream: S, resolve: R)
    where
        S: AsyncRead + AsyncWrite + Unpin,
        R: Fn(String, u16) -> F,
        F: Future<Output = Result<SocketAddr, OpenError>>,
    {
        // The owner switched UDP off: a gateway that still asks (the switch is announced at connect) is refused.
        let allowed = self.gate.current().is_none() && self.gate.owner_policy().allow_udp;
        let socket = match (allowed, UdpSocket::bind((std::net::Ipv4Addr::UNSPECIFIED, 0)).await) {
            (true, Ok(socket)) => socket,
            _ => {
                let _ = write_frame(&mut stream, &OpenResponse::refused(OpenError::Unavailable)).await;

                return;
            }
        };

        if write_frame(&mut stream, &OpenResponse::ACCEPTED).await.is_err() {
            return;
        }

        let _session = self.traffic.start_session();
        let (gateway_read, gateway_write) = stream.split();
        let peers = Mutex::new(HashSet::new());
        let mut paused = self.gate.subscribe();

        tokio::select! {
            _ = self.udp_out(gateway_read, &socket, &peers, resolve) => {}
            _ = self.udp_in(gateway_write, &socket, &peers) => {}
            _ = paused.wait_for(Option::is_some) => {}
        }
    }

    /// Gateway to destinations.
    async fn udp_out<R, Res, F>(
        &self,
        mut gateway: R,
        socket: &UdpSocket,
        peers: &Mutex<HashSet<SocketAddr>>,
        resolve: Res,
    ) where
        R: AsyncRead + Unpin,
        Res: Fn(String, u16) -> F,
        F: Future<Output = Result<SocketAddr, OpenError>>,
    {
        let mut resolved: HashMap<(String, u16), Option<SocketAddr>> = HashMap::new();
        let mut cap = DatagramCap::new(Instant::now());

        while let Ok(Datagram { host, port, payload }) = read_datagram(&mut gateway).await {
            let key = (host, port);
            let destination = match resolved.get(&key) {
                Some(destination) => *destination,
                None => {
                    let destination = resolve(key.0.clone(), port).await;

                    // A failed lookup passes (a spent budget, a resolver out of reach): remembering it would cut the
                    // name off for as long as the association lives.
                    if resolved.len() < MAX_UDP_RESOLVED && destination != Err(OpenError::DnsFailed) {
                        resolved.insert(key, destination.ok());
                    }

                    destination.ok()
                }
            };

            let Some(destination) = destination else {
                continue;
            };

            // The hard ceiling of the association: the excess is dropped, the association stays.
            if !cap.admit(payload.len(), Instant::now()) {
                continue;
            }

            {
                let mut peers = peers.lock().unwrap_or_else(PoisonError::into_inner);

                if peers.len() >= MAX_UDP_PEERS && !peers.contains(&destination) {
                    continue;
                }

                peers.insert(destination);
            }

            self.gate.throttle(Direction::Down, payload.len()).await;

            if socket.send_to(&payload, destination).await.is_ok() {
                self.traffic.add(Direction::Down, payload.len());
            }
        }
    }

    /// Destinations to the gateway.
    async fn udp_in<W>(&self, mut gateway: W, socket: &UdpSocket, peers: &Mutex<HashSet<SocketAddr>>)
    where
        W: AsyncWrite + Unpin,
    {
        // Room for any datagram: Windows fails the receive of one that does not fit.
        let mut buffer = vec![0u8; usize::from(u16::MAX)];
        let mut cap = DatagramCap::new(Instant::now());

        loop {
            let (read, from) = match socket.recv_from(&mut buffer).await {
                Ok(received) => received,
                // Windows reports here that an earlier datagram met a closed port; the other destinations go on.
                Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => continue,
                Err(_) => return,
            };
            let known = peers.lock().unwrap_or_else(PoisonError::into_inner).contains(&from);

            if !known || read > MAX_PAYLOAD_BYTES || !cap.admit(read, Instant::now()) {
                continue;
            }

            self.gate.throttle(Direction::Up, read).await;

            let answer = Datagram {
                host: from.ip().to_string(),
                port: from.port(),
                payload: buffer[..read].to_vec(),
            };

            if write_datagram(&mut gateway, &answer).await.is_err() {
                return;
            }

            self.traffic.add(Direction::Up, read);
        }
    }

    /// Answers the open request with the outcome of connecting, then relays an accepted stream.
    pub async fn serve_target<S>(&self, mut stream: S, target: Result<TcpStream, OpenError>)
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        match target {
            Err(error) => {
                tracing::debug!(?error, "refused a proxied connection");
                let _ = write_frame(&mut stream, &OpenResponse::refused(error)).await;
            }
            Ok(target) => {
                if write_frame(&mut stream, &OpenResponse::ACCEPTED).await.is_ok() {
                    let _session = self.traffic.start_session();

                    self.pipe(stream, target.compat()).await;
                }
            }
        }
    }

    /// Copies both ways until both sides finish, one finishes and the other falls silent, or the node pauses.
    pub async fn pipe<A, B>(&self, stream: A, target: B)
    where
        A: AsyncRead + AsyncWrite + Unpin,
        B: AsyncRead + AsyncWrite + Unpin,
    {
        self.pipe_with(stream, target, HALF_CLOSED_IDLE_TIMEOUT, TARGET_WRITE_TIMEOUT)
            .await;
    }

    /// [`Self::pipe`] with chosen timeouts (a test uses short ones).
    async fn pipe_with<A, B>(&self, stream: A, target: B, half_closed_idle: Duration, target_write: Duration)
    where
        A: AsyncRead + AsyncWrite + Unpin,
        B: AsyncRead + AsyncWrite + Unpin,
    {
        let (stream_read, stream_write) = stream.split();
        let (target_read, target_half) = target.split();
        let mut paused = self.gate.subscribe();
        let half_closed = CancellationToken::new();
        let silence = || async {
            half_closed.cancelled().await;
            tokio::time::sleep(half_closed_idle).await;
        };
        let transfer = future::join(
            async {
                let _finished = half_closed.clone().drop_guard();

                self.copy(stream_read, target_half, Direction::Down, silence, target_write)
                    .await
            },
            async {
                let _finished = half_closed.clone().drop_guard();

                // The client may stop reading for as long as it likes (a paused download).
                self.copy(target_read, stream_write, Direction::Up, silence, Duration::MAX)
                    .await
            },
        );

        tokio::select! {
            _ = transfer => {}
            _ = paused.wait_for(Option::is_some) => {}
        }
    }

    async fn copy<R, W, F>(
        &self,
        mut reader: R,
        mut writer: W,
        direction: Direction,
        silence: impl Fn() -> F,
        write_timeout: Duration,
    ) -> std::io::Result<()>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
        F: Future<Output = ()>,
    {
        let mut buffer = vec![0u8; RELAY_BUFFER_BYTES];

        loop {
            let read = tokio::select! {
                read = reader.read(&mut buffer) => read?,
                () = silence() => return Err(std::io::ErrorKind::TimedOut.into()),
            };

            if read == 0 {
                return writer.close().await;
            }

            self.gate.throttle(direction, read).await;
            tokio::time::timeout(write_timeout, writer.write_all(&buffer[..read])).await??;
            self.traffic.add(direction, read);
        }
    }
}

/// Applies the port and address policy, then connects to the first reachable vetted address.
pub async fn connect_target(resolver: &Resolver, request: &OpenRequest, reach: Reach) -> Result<TcpStream, OpenError> {
    precheck(Protocol::Tcp, &request.host, request.port, reach)?;

    // Connecting to the vetted addresses, not the name, leaves no second lookup that could rebind into the LAN.
    for address in resolve_target(resolver, Protocol::Tcp, &request.host, request.port, reach, None).await? {
        if let Ok(Ok(stream)) = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(address)).await {
            return Ok(stream);
        }
    }

    Err(OpenError::ConnectFailed)
}

/// The destination of a datagram: the address rules of TCP with the UDP ports, one address. The socket is IPv4, so an
/// IPv6 destination is not reachable and is refused like a failed lookup.
async fn resolve_udp_target(
    resolver: &Resolver,
    host: &str,
    port: u16,
    reach: Reach,
    budget: &DnsBudget,
) -> Result<SocketAddr, OpenError> {
    precheck(Protocol::Udp, host, port, reach)?;

    resolve_target(resolver, Protocol::Udp, host, port, reach, Some(budget))
        .await?
        .into_iter()
        .find(SocketAddr::is_ipv4)
        .ok_or(OpenError::DnsFailed)
}

/// Resolves on the node (DoH, see [`crate::dns`]) and refuses when ANY answer is one the flow may not reach: a name
/// mixing public and private answers is treated as an attempt to reach the participant's network. A lookup over a
/// ceiling is refused as a failed one, without asking any resolver.
pub async fn resolve_target(
    resolver: &Resolver,
    protocol: Protocol,
    host: &str,
    port: u16,
    reach: Reach,
    association: Option<&DnsBudget>,
) -> Result<Vec<SocketAddr>, OpenError> {
    let literal = host.trim_start_matches('[').trim_end_matches(']');
    let addresses: Vec<IpAddr> = match literal.parse::<IpAddr>() {
        Ok(ip) => vec![ip],
        Err(_) => resolver
            .lookup(host, association)
            .await
            .map_err(|_| OpenError::DnsFailed)?,
    };

    if addresses.is_empty() {
        return Err(OpenError::DnsFailed);
    }

    for address in &addresses {
        admit(protocol, *address, port, reach)?;

        if is_own_network(*address) {
            return Err(OpenError::ForbiddenAddress);
        }
    }

    Ok(addresses
        .into_iter()
        .map(|address| SocketAddr::new(address, port))
        .collect())
}

/// Whether an admitted address is this device or its own IPv6 network. Public addresses can be both: a server's own
/// address reaches services its firewall hides, and the devices of a home share its global /64, where no NAT stands
/// between them and this node. The system's route tells which address the node would use; connecting a UDP socket asks
/// for it and sends nothing.
fn is_own_network(address: IpAddr) -> bool {
    let address = address.to_canonical();
    let any: IpAddr = match address {
        IpAddr::V4(_) => std::net::Ipv4Addr::UNSPECIFIED.into(),
        IpAddr::V6(_) => std::net::Ipv6Addr::UNSPECIFIED.into(),
    };

    std::net::UdpSocket::bind((any, 0))
        .and_then(|socket| {
            socket.connect((address, DEFAULT_UDP_PORTS[0]))?;
            socket.local_addr()
        })
        .is_ok_and(|own| shares_network(own.ip(), address))
}

fn shares_network(own: IpAddr, address: IpAddr) -> bool {
    match (own, address) {
        (IpAddr::V6(own), IpAddr::V6(address)) => own.segments()[..4] == address.segments()[..4],
        _ => own == address,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::Limits;

    /// The public addresses of this device and of its IPv6 neighbours are as closed as the private ones.
    #[test]
    fn the_device_and_its_ipv6_network_are_recognised_by_their_public_addresses() {
        let shares = |own: &str, address: &str| shares_network(own.parse().unwrap(), address.parse().unwrap());

        assert!(shares("2a02:810:1:2::5", "2a02:810:1:2:aaaa::1"), "a neighbour at home");
        assert!(!shares("2a02:810:1:2::5", "2a02:810:1:3::1"));
        assert!(shares("93.184.216.34", "93.184.216.34"), "a server's own address");
        assert!(!shares("93.184.216.34", "93.184.216.35"));

        // The system really answers with the device's own address, for the mapped form of an address too.
        assert!(is_own_network("127.0.0.1".parse().unwrap()));
        assert!(is_own_network("::ffff:127.0.0.1".parse().unwrap()));
        assert!(!is_own_network("93.184.216.34".parse().unwrap()));
        assert!(!is_own_network("::ffff:93.184.216.34".parse().unwrap()));
    }

    /// The owner's flag lends the LAN, never the device: its own LAN address is refused like the loopback.
    #[tokio::test]
    async fn the_owner_flag_does_not_open_the_devices_own_lan_address() {
        let probe = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        let own = probe
            .connect("192.0.2.1:443")
            .and_then(|()| probe.local_addr())
            .map(|own| own.ip());

        // A machine with no network, or with a public address, has no such address to test.
        let Some(own) = own
            .ok()
            .filter(|own| rh_tunnel_protocol::net_policy::is_lan_private_ip(*own))
        else {
            return;
        };

        assert_eq!(
            connect_target(&resolver(&[]), &open(&own.to_string(), 5000), OWNER_WITH_FLAG)
                .await
                .err(),
            Some(OpenError::ForbiddenAddress)
        );
    }

    /// A website that ignores the end of the client's side, or stops reading, must not keep the stream forever.
    #[tokio::test]
    async fn a_silent_website_does_not_hold_a_stream_the_gateway_has_left() {
        const SHORT: Duration = Duration::from_millis(100);

        let relay = Relay {
            gate: Arc::new(Gate::new(Limits::default())),
            traffic: Arc::default(),
        };
        let ends = |relay: Relay, stream: tokio::io::DuplexStream, target: tokio::io::DuplexStream| async move {
            tokio::time::timeout(
                Duration::from_secs(5),
                relay.pipe_with(stream.compat(), target.compat(), SHORT, SHORT),
            )
            .await
            .is_ok()
        };

        // The gateway's end is gone, the website neither answers nor closes.
        let (stream, gateway) = tokio::io::duplex(1024);
        let (target, _website) = tokio::io::duplex(1024);

        drop(gateway);
        assert!(ends(relay.clone(), stream, target).await);

        // The website does not read, so the pipe is busy writing and cannot see that the gateway's end is gone.
        let (stream, mut gateway) = tokio::io::duplex(1024);
        let (target, _website) = tokio::io::duplex(16);

        tokio::io::AsyncWriteExt::write_all(&mut gateway, &[0; 512])
            .await
            .unwrap();
        drop(gateway);
        assert!(ends(relay, stream, target).await);
    }

    /// A datagram to a closed port and a lookup that failed once cost the association nothing.
    #[tokio::test]
    async fn an_association_survives_a_closed_port_and_a_passing_lookup_failure() {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_address = echo.local_addr().unwrap();
        let closed_address = UdpSocket::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
        let relay = Relay {
            gate: Arc::new(Gate::new(Limits::default())),
            traffic: Arc::default(),
        };
        let (stream, gateway) = tokio::io::duplex(64 * 1024);
        let failed_once = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let association = tokio::spawn(async move {
            relay
                .serve_udp_with(stream.compat(), move |host, _| {
                    let failed_once = failed_once.clone();

                    async move {
                        match host.as_str() {
                            "closed.test" => Ok(closed_address),
                            _ if failed_once.swap(true, std::sync::atomic::Ordering::SeqCst) => Ok(echo_address),
                            _ => Err(OpenError::DnsFailed),
                        }
                    }
                })
                .await;
        });
        let mut gateway = gateway.compat();

        rh_tunnel_protocol::open::read_frame::<_, OpenResponse>(&mut gateway)
            .await
            .unwrap();

        // The first datagram to the echo server falls to the failed lookup, the second one arrives.
        for host in ["closed.test", "echo.test", "echo.test"] {
            let datagram = Datagram {
                host: host.into(),
                port: 443,
                payload: b"ping".to_vec(),
            };

            write_datagram(&mut gateway, &datagram).await.unwrap();
            // Windows reports the closed port with a delay.
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        let mut received = [0u8; 16];
        let (_, node_socket) = tokio::time::timeout(Duration::from_secs(5), echo.recv_from(&mut received))
            .await
            .expect("the name must be looked up again")
            .unwrap();

        echo.send_to(b"pong", node_socket).await.unwrap();

        assert_eq!(read_datagram(&mut gateway).await.unwrap().payload, b"pong");
        drop(gateway);
        association.await.unwrap();
    }

    const OWNER_WITH_FLAG: Reach = Reach::new(true, true);

    fn open(host: &str, port: u16) -> OpenRequest {
        OpenRequest {
            host: host.into(),
            port,
            owner: false,
        }
    }

    /// A resolver with a fixed table, and no network behind it: a name outside the table fails.
    fn resolver(table: &[(&'static str, &'static str)]) -> Resolver {
        let table: Vec<(&str, IpAddr)> = table.iter().map(|(name, ip)| (*name, ip.parse().unwrap())).collect();

        Resolver::with_lookups(
            Arc::new(move |host| {
                let found = table.iter().find(|(name, _)| *name == host).map(|(_, ip)| *ip);

                Box::pin(async move {
                    found
                        .map(|ip| dns::Answers {
                            addresses: vec![ip],
                            ttl: Duration::from_secs(60),
                        })
                        .ok_or_else(|| std::io::Error::other("no such name"))
                })
            }),
            Arc::new(|_| Box::pin(async { Err(std::io::Error::other("no system resolver in a test")) })),
            Duration::from_secs(60),
        )
    }

    #[tokio::test]
    async fn refuses_private_targets_and_foreign_ports() {
        for host in [
            "127.0.0.1",
            "10.0.0.5",
            "192.168.1.1",
            "169.254.169.254",
            "[::1]",
            "fe80::1",
            "localhost",
        ] {
            assert_eq!(
                connect_target(&resolver(&[]), &open(host, 443), Reach::default())
                    .await
                    .err(),
                Some(OpenError::ForbiddenAddress),
                "{host}"
            );
        }

        for host in ["127.0.0.1", "169.254.169.254", "[::1]", "fe80::1", "localhost"] {
            assert_eq!(
                connect_target(&resolver(&[]), &open(host, 443), OWNER_WITH_FLAG)
                    .await
                    .err(),
                Some(OpenError::ForbiddenAddress),
                "{host} stays closed for the owner too"
            );
        }

        for port in [22, 5000, 8080] {
            assert_eq!(
                connect_target(&resolver(&[]), &open("8.8.8.8", port), Reach::default())
                    .await
                    .err(),
                Some(OpenError::ForbiddenPort),
                "port {port} is not a web port"
            );
        }
    }

    #[tokio::test]
    async fn udp_destinations_follow_the_tcp_address_rules_and_get_port_443_only() {
        for (host, port, error) in [
            ("127.0.0.1", 443, OpenError::ForbiddenAddress),
            ("10.1.2.3", 443, OpenError::ForbiddenAddress),
            ("localhost", 443, OpenError::ForbiddenAddress),
            ("8.8.8.8", 53, OpenError::ForbiddenPort),
            ("8.8.8.8", 80, OpenError::ForbiddenPort),
            ("8.8.8.8", 25, OpenError::ForbiddenPort),
            ("2606:4700::1111", 443, OpenError::DnsFailed),
        ] {
            assert_eq!(
                resolve_udp_target(&resolver(&[]), host, port, Reach::default(), &DnsBudget::association()).await,
                Err(error),
                "{host}:{port}"
            );
        }

        assert_eq!(
            resolve_udp_target(
                &resolver(&[]),
                "8.8.8.8",
                443,
                Reach::default(),
                &DnsBudget::association()
            )
            .await,
            Ok(SocketAddr::from(([8, 8, 8, 8], 443)))
        );
    }

    #[tokio::test]
    async fn a_udp_association_sends_datagrams_on_and_returns_only_the_answers_of_destinations_it_sent_to() {
        use tokio::io::duplex;

        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_address = echo.local_addr().unwrap();
        let stranger = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay = Relay {
            gate: Arc::new(Gate::new(Limits::default())),
            traffic: Arc::default(),
        };
        let (stream, gateway) = duplex(64 * 1024);
        let association = {
            let relay = relay.clone();

            // The names of this test are not public: the injected resolution maps one to the local echo server and
            // refuses the rest as the real one refuses private addresses.
            tokio::spawn(async move {
                relay
                    .serve_udp_with(stream.compat(), move |host, _| async move {
                        if host == "echo.test" {
                            Ok(echo_address)
                        } else {
                            Err(OpenError::ForbiddenAddress)
                        }
                    })
                    .await;
            })
        };
        let mut gateway = gateway.compat();

        assert_eq!(
            rh_tunnel_protocol::open::read_frame::<_, OpenResponse>(&mut gateway)
                .await
                .unwrap(),
            OpenResponse::ACCEPTED
        );

        let send = |host: &str, payload: &[u8]| Datagram {
            host: host.into(),
            port: 443,
            payload: payload.to_vec(),
        };

        // A datagram to a refused destination is dropped; one to the echo server comes back from its address.
        write_datagram(&mut gateway, &send("192.168.1.1", b"lan"))
            .await
            .unwrap();
        write_datagram(&mut gateway, &send("echo.test", b"hello"))
            .await
            .unwrap();

        let mut received = vec![0u8; 64];
        let (read, node_socket) = echo.recv_from(&mut received).await.unwrap();

        assert_eq!(&received[..read], b"hello");

        // A host that was never sent to cannot use the node's socket to reach the gateway's client.
        stranger.send_to(b"intruder", node_socket).await.unwrap();
        echo.send_to(b"world", node_socket).await.unwrap();

        let answer = read_datagram(&mut gateway).await.unwrap();

        assert_eq!(
            answer,
            Datagram {
                host: "127.0.0.1".into(),
                port: echo_address.port(),
                payload: b"world".to_vec()
            }
        );

        let totals = relay.traffic.totals();

        assert_eq!((totals.down, totals.up), (5, 5));

        drop(gateway);
        association.await.unwrap();
    }

    /// The flag is read per datagram, so an open association loses the LAN the moment the owner switches it off.
    #[tokio::test]
    async fn an_open_association_loses_the_lan_when_the_flag_goes_off() {
        let on = Limits {
            allow_local_network: true,
            ..Limits::default()
        };
        let gate = Arc::new(Gate::new(on.clone()));
        let relay = Relay {
            gate: gate.clone(),
            traffic: Arc::default(),
        };
        let budget = DnsBudget::association();

        assert_eq!(
            relay.resolve_datagram(true, "192.168.1.9", 5000, &budget).await,
            Ok(SocketAddr::from(([192, 168, 1, 9], 5000)))
        );

        gate.set_limits(Limits {
            allow_local_network: false,
            ..on
        });

        assert_eq!(
            relay.resolve_datagram(true, "192.168.1.9", 5000, &budget).await,
            Err(OpenError::ForbiddenAddress)
        );
    }

    #[tokio::test]
    async fn refuses_a_name_after_it_resolves_to_a_private_address() {
        // The names pass the name check on purpose: the refusal must come from the resolved addresses.
        let resolver = resolver(&[("rebind.example", "127.0.0.1"), ("nas.example", "192.168.31.5")]);
        let resolve = |host, reach| resolve_target(&resolver, Protocol::Tcp, host, 443, reach, None);

        // A name that resolves to the loopback (DNS rebinding) is refused always, with the flag and the owner mark too.
        for reach in [Reach::default(), OWNER_WITH_FLAG] {
            assert_eq!(resolve("rebind.example", reach).await, Err(OpenError::ForbiddenAddress));
        }

        // A name that resolves into the LAN is the owner's alone.
        assert_eq!(
            resolve("nas.example", Reach::default()).await,
            Err(OpenError::ForbiddenAddress)
        );
        assert_eq!(
            resolve("nas.example", Reach::new(true, false)).await,
            Err(OpenError::ForbiddenAddress)
        );
        assert_eq!(
            resolve("nas.example", OWNER_WITH_FLAG).await,
            Ok(vec![SocketAddr::from(([192, 168, 31, 5], 443))])
        );
    }

    /// With UDP switched off an association is refused, never silently served.
    #[tokio::test]
    async fn an_association_is_refused_while_the_owner_has_udp_switched_off() {
        let relay = Relay {
            gate: Arc::new(Gate::new(Limits {
                allow_udp: false,
                ..Limits::default()
            })),
            traffic: Arc::default(),
        };
        let (stream, gateway) = tokio::io::duplex(1024);
        let mut gateway = gateway.compat();

        relay.serve_udp(stream.compat(), false).await;

        assert_eq!(
            rh_tunnel_protocol::open::read_frame::<_, OpenResponse>(&mut gateway)
                .await
                .unwrap(),
            OpenResponse::refused(OpenError::Unavailable)
        );
    }

    #[tokio::test]
    async fn pipes_both_ways_and_counts_volumes() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, duplex};

        let relay = Relay {
            gate: Arc::new(Gate::new(Limits::default())),
            traffic: Arc::default(),
        };
        let (stream, mut gateway) = duplex(1024);
        let (target, mut website) = duplex(1024);
        let piping = {
            let relay = relay.clone();

            tokio::spawn(async move { relay.pipe(stream.compat(), target.compat()).await })
        };

        gateway.write_all(b"request").await.unwrap();
        gateway.shutdown().await.unwrap();

        let mut received = Vec::new();

        website.read_to_end(&mut received).await.unwrap();
        website.write_all(b"response!").await.unwrap();
        website.shutdown().await.unwrap();

        let mut answered = Vec::new();

        gateway.read_to_end(&mut answered).await.unwrap();
        piping.await.unwrap();

        assert_eq!(
            (received.as_slice(), answered.as_slice()),
            (&b"request"[..], &b"response!"[..])
        );

        let totals = relay.traffic.totals();

        assert_eq!((totals.down, totals.up), (7, 9));
    }
}
