//! TCP pin control through a real Android exit.
//!
//! Same shape as `android_exit_pin_control` but over a real IPv4 TCP handshake, so
//! the pin policy is exercised on the path a browser actually uses. `positive`
//! means this node is the pin and MUST complete a handshake and echo; `negative`
//! means the app pins someone else and must get nothing.
//!
//! `PIN_GATE` holds the measurement window closed until the caller has pinned,
//! enabled and dialled the app, because UI automation otherwise eats the window.
use fips_android::exit;
use smoltcp::{
    iface::{Config, Interface, SocketSet},
    phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::tcp,
    wire::{HardwareAddress, IpCidr},
};
use std::{
    collections::VecDeque,
    net::Ipv6Addr,
    time::{Duration, Instant},
};

#[derive(Default)]
struct Wire {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
}
struct Rx(Vec<u8>);
struct Tx<'a>(&'a mut VecDeque<Vec<u8>>);
impl RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}
impl TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut bytes = vec![0; len];
        let result = f(&mut bytes);
        self.0.push_back(bytes);
        result
    }
}
impl Device for Wire {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;
    fn receive(&mut self, _: smoltcp::time::Instant) -> Option<(Rx, Tx<'_>)> {
        self.rx.pop_front().map(|p| (Rx(p), Tx(&mut self.tx)))
    }
    fn transmit(&mut self, _: smoltcp::time::Instant) -> Option<Tx<'_>> {
        Some(Tx(&mut self.tx))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = 1200;
        c
    }
}

fn main() {
    // Without a subscriber every fips handshake message is discarded, which is why
    // a failing promotion left no trace. Debug level, because promotion decisions are
    // logged below info.
    fips_android::init_logging(Some("debug"));
    let mut argv = std::env::args().skip(1);
    let phone: Ipv6Addr = argv.next().expect("phone IPv6").parse().unwrap();
    // Optional phone npub: when given, seed it as a static peer. The passing host
    // test configures peers explicitly before either node starts; a node that only
    // receives an inbound handshake forms peers but never a session, so packets
    // arrive and none decrypt.
    // Passed as an argument too: the isolated runner goes through sudo, which
    // strips the environment, so an env-only value silently disappears.
    let mut phone_npub: Option<String> = std::env::var("PHONE_EXIT_PHONE_NPUB").ok();
    let mode = argv.next().unwrap_or_else(|| "positive".into());
    let negative = mode == "negative";
    // Remaining arguments are unordered: a bare number is the destination port, and
    // anything else is the gate path. Callers pass the gate as an argument because
    // the isolated runner goes through sudo, which strips the environment, so an
    // env-only gate silently vanishes and the window starts before the app is pinned.
    let mut dst_port: u16 = 19284;
    let mut gate: Option<String> = None;
    let mut public_dst: Option<std::net::Ipv4Addr> = None;
    let mut harness_nsec: Option<String> = None;
    // `sudo -n unshare` in the isolated runner strips the environment, so this must
    // arrive as an argument (an env-only flag silently disappears).
    let mut use_tcp = false;
    for arg in argv {
        if let Ok(p) = arg.parse::<u16>() {
            dst_port = p;
        } else if arg.starts_with("npub1") {
            phone_npub = Some(arg);
        } else if arg.eq_ignore_ascii_case("tcp") {
            use_tcp = true;
        } else if arg.starts_with("nsec1") {
            harness_nsec = Some(arg);
        } else if let Ok(ip) = arg.parse::<std::net::Ipv4Addr>() {
            // An address that is not the emulator host alias sends the probe out to the
            // real internet, which is what an exit is for.
            public_dst = Some(ip);
        } else {
            gate = Some(arg);
        }
    }
    if gate.is_none() {
        gate = std::env::var("PIN_GATE").ok();
    }
    let src_port: u16 = 40127;

    // Reuse one identity across runs when asked. The phone keeps promoted entries for
    // peers that have gone away, so a fresh identity each run fills its table with dead
    // entries and the live node is never admitted.
    let id = match harness_nsec.or_else(|| std::env::var("PIN_HARNESS_NSEC").ok()) {
        Some(nsec) if !nsec.is_empty() => fips::Identity::from_secret_key(
            fips::identity::decode_nsec(&nsec).expect("harness nsec"),
        ),
        _ => fips::Identity::generate(),
    };
    let ours = *id.address().as_bytes();
    let nonce = format!("tcp-pin-{}", id.npub()).into_bytes();
    println!("NODE_NPUB={}", id.npub());

    let mut c = fips::Config::new();
    c.node.identity.nsec = Some(fips::identity::encode_nsec(&id.keypair().secret_key()));
    // FIPS_TRANSPORT=tcp puts the mesh itself on TCP so the leg can run over
    // `adb reverse`, which is TCP-only. The emulator's user-mode NAT drops
    // host->guest UDP (measured: phone tx=34/rx=34 clean, harness 131 sent/7
    // received), so a UDP-only test measures slirp, not the exit.
    let tcp_transport = use_tcp;
    if tcp_transport {
        c.transports.tcp = fips::config::TransportInstances::Single(fips::config::TcpConfig {
            bind_addr: Some("127.0.0.1:19289".into()),
            ..Default::default()
        });
    } else {
        c.transports.udp = fips::config::TransportInstances::Single(fips::config::UdpConfig {
            // Must match the port the caller dials (the UDP pin control uses 19285);
            // a mismatch yields no session at all and looks like a pin refusal.
            bind_addr: Some("127.0.0.1:19285".into()),
            ..Default::default()
        });
    }
    c.tun.enabled = true;
    c.dns.enabled = false;
    c.node.control.enabled = false;
    if let Some(npub) = phone_npub {
        // In TCP mode the peer is reached through `adb reverse tcp:19289 tcp:19289`,
        // so the phone dials 127.0.0.1:19289 on its own loopback and adb forwards it
        // to this harness. Nothing crosses slirp.
        let (kind, addr) = if tcp_transport {
            ("tcp", "10.0.2.2:19289".to_string())
        } else {
            ("udp", "10.0.2.2:19285".to_string())
        };
        c.peers
            .push(fips::config::PeerConfig::new(npub, kind, addr));
    }

    let mut wire = Wire::default();
    let mut cfg = Config::new(HardwareAddress::Ip);
    cfg.random_seed = 11;
    let start = Instant::now();
    let mut iface = Interface::new(cfg, &mut wire, smoltcp::time::Instant::from_millis(0));
    iface.update_ip_addrs(|ips| {
        ips.push(IpCidr::new(exit::inner_ipv4(&ours).into(), 0))
            .unwrap();
    });
    let mut sockets = SocketSet::new(vec![]);
    let handle = sockets.add(tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; 8192]),
        tcp::SocketBuffer::new(vec![0; 8192]),
    ));
    sockets
        .get_mut::<tcp::Socket>(handle)
        .connect(
            iface.context(),
            (
                // An IPv4 literal argument sends the probe to a real internet address
                // instead of the emulator host alias, which the phone treats as local.
                public_dst.unwrap_or(std::net::Ipv4Addr::new(10, 0, 2, 2)),
                dst_port,
            ),
            src_port,
        )
        .unwrap();

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let expect = nonce.clone();
    let got = rt.block_on(async move {
        let mut node = fips::Node::new(c).unwrap();
        let (out, input) = node.enable_app_owned_tun();
        node.start().await.unwrap();
        println!(
            "READY destination={}:{dst_port} source_port={src_port} mode={mode}",
            public_dst.unwrap_or(std::net::Ipv4Addr::new(10, 0, 2, 2))
        );
        let (stop, wait) = tokio::sync::oneshot::channel::<()>();
        let probe = async {
            // The gate is awaited INSIDE this future, which runs concurrently with
            // the node's rx loop. Awaiting it before the join stalls the node, so the
            // phone can dial the underlay but never completes a session, and every
            // gated run records sess 0 for reasons that have nothing to do with the
            // pin policy.
            if let Some(gate) = gate {
                let waited = Instant::now();
                while !std::path::Path::new(&gate).exists() {
                    if waited.elapsed() > Duration::from_secs(600) {
                        panic!("gate never opened: {gate}");
                    }
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
                println!("GATE_OPEN after {:?}", waited.elapsed());
            }
            let mut sent = 0usize;
            let mut got: Vec<u8> = vec![];
            let mut first: Option<Duration> = None;
            let mut inner_packets = 0usize;
            let mut inner_sent = 0usize;
            let end = Instant::now() + Duration::from_secs(240);
            while Instant::now() < end {
                while let Ok(p) = input.try_recv() {
                    inner_packets += 1;
                    match exit::unwrap(&p, &phone.octets()) {
                        Some(inner) => wire.rx.push_back(inner.to_vec()),
                        None => {
                            // Log why the filter rejected it: the first bytes tell
                            // IPIP-and-wrong-address apart from not-IPIP at all.
                            if inner_packets <= 4 {
                                let ver = p.first().copied().unwrap_or(0) >> 4;
                                let proto = p.get(6).copied().unwrap_or(0);
                                let emb = if p.len() >= 24 { &p[8..24] } else { &p[..] };
                                println!(
                                    "UNWRAP_REJECT n={} len={} ipver={} proto={} emb={:02x?} want={:02x?}",
                                    inner_packets,
                                    p.len(),
                                    ver,
                                    proto,
                                    emb,
                                    &phone.octets()[..]
                                );
                            }
                        }
                    }
                }
                iface.poll(
                    smoltcp::time::Instant::from_millis(start.elapsed().as_millis() as i64),
                    &mut wire,
                    &mut sockets,
                );
                let sock = sockets.get_mut::<tcp::Socket>(handle);
                if sock.can_send() && sent < nonce.len() {
                    sent += sock.send_slice(&nonce[sent..]).unwrap();
                }
                if sock.can_recv() {
                    sock.recv(|b| {
                        got.extend_from_slice(b);
                        (b.len(), ())
                    })
                    .unwrap();
                    if first.is_none() && !got.is_empty() {
                        first = Some(start.elapsed());
                    }
                }
                // Every IPIP packet the stack emits must be wrapped and sent. Without
                // this the harness never sends an inner packet, so the exit has nothing
                // to forward and the only traffic seen is ICMPv6 keepalive (proto 58),
                // which exit::unwrap correctly rejects.
                while let Some(p) = wire.tx.pop_front() {
                    let wrapped = exit::wrap(&p, &ours, &phone.octets());
                    if inner_sent < 3 {
                        println!(
                            "SEND inner={} wrapped_len={}",
                            inner_sent + 1,
                            wrapped.len()
                        );
                    }
                    inner_sent += 1;
                    out.send(wrapped).await.unwrap();
                }
                if got.len() >= nonce.len() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            // inner_packets>0 proves a session existed at some point in the window,
            // even if it is gone by the time the counters are read at the end.
            println!(
                "FIRST_BYTES={:?} BYTES={} INNER_PACKETS={} SENT={}",
                first.map(|d| d.as_secs_f64()),
                got.len(),
                inner_packets,
                inner_sent
            );
            let _ = stop.send(());
            got
        };
        let (_, got) = tokio::join!(
            node.run_rx_loop_with_shutdown(async {
                let _ = wait.await;
            }),
            probe
        );
        // Report this side's own view: a failure with sessions>0 means the mesh was
        // established and forwarding broke, while sessions=0 means no session ever
        // formed and the pin policy was never exercised at all.
        println!(
            "HARNESS peers={} sessions={}",
            node.peer_count(),
            node.session_count()
        );
        // Dump the handshake-relevant lines so a failed promotion explains itself.
        for line in fips_android::logbuf::recent(4000).lines() {
            let l = line.to_ascii_lowercase();
            if l.contains("handshake")
                || l.contains("promot")
                || l.contains("reject")
                || l.contains("session")
                || l.contains("peer")
            {
                println!("TRACE {line}");
            }
        }
        node.finish_shutdown().await;
        got
    });

    if negative {
        assert!(got.is_empty(), "non-pinned peer completed a TCP exchange");
        println!("PASS non-pinned peer gets no TCP forwarding");
    } else {
        if public_dst.is_some() {
            // A real internet peer answers with its own bytes, not our nonce. What matters
            // is that a reply traversed the exit at all.
            assert!(
                !got.is_empty(),
                "pinned peer sent the probe but nothing came back through the exit"
            );
        } else {
            assert_eq!(got, expect, "pinned peer did not complete the TCP roundtrip");
        }
        println!("PASS pinned peer completes a TCP roundtrip");
    }
}
