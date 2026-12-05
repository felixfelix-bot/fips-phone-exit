//! A/B pin control through a real Android exit.
//!
//! Same binary, same packet, same ports, same destination — only the app's pin
//! differs. `positive` means this node is the pin and MUST receive replies;
//! `negative` means the app pins someone else and MUST receive none. The
//! positive leg is the control that makes the negative leg mean something.
use fips_android::exit;
use std::{
    net::Ipv6Addr,
    time::{Duration, Instant},
};

fn main() {
    let mut argv = std::env::args().skip(1);
    let phone: Ipv6Addr = argv.next().expect("phone IPv6").parse().unwrap();
    let negative = argv.next().as_deref() == Some("negative");
    // The gate path arrives as an argument as well as an env var: the isolated runner
    // goes through sudo, which strips the environment, so an env-only gate silently
    // disappears and the window starts before the app is pinned.
    let gate_arg: Option<String> = argv.find(|a| !a.parse::<u16>().is_ok())
        .or_else(|| std::env::var("PIN_GATE").ok());
    let id = fips::Identity::generate();
    let ours = *id.address().as_bytes();
    let nonce = format!("pin-{}", id.npub()).into_bytes();
    eprintln!("NODE_NPUB={}", id.npub());

    let mut ip = vec![0u8; 28 + nonce.len()];
    ip[0] = 0x45;
    let len = ip.len() as u16;
    ip[2..4].copy_from_slice(&len.to_be_bytes());
    ip[8] = 64;
    ip[9] = 17;
    ip[12..16].copy_from_slice(&exit::inner_ipv4(&ours).octets());
    ip[16..20].copy_from_slice(&[10, 0, 2, 2]);
    ip[20..22].copy_from_slice(&40128u16.to_be_bytes());
    ip[22..24].copy_from_slice(&19284u16.to_be_bytes());
    ip[24..26].copy_from_slice(&(len - 20).to_be_bytes());
    ip[28..].copy_from_slice(&nonce);
    let sum: u32 = ip[..20]
        .chunks_exact(2)
        .map(|p| u16::from_be_bytes([p[0], p[1]]) as u32)
        .sum();
    ip[10..12].copy_from_slice(&(!(((sum & 0xffff) + (sum >> 16)) as u16)).to_be_bytes());
    let outer = exit::wrap(&ip, &ours, &phone.octets());

    let mut c = fips::Config::new();
    c.node.identity.nsec = Some(fips::identity::encode_nsec(&id.keypair().secret_key()));
    c.transports.udp = fips::config::TransportInstances::Single(fips::config::UdpConfig {
        bind_addr: Some("127.0.0.1:19285".into()),
        ..Default::default()
    });
    c.tun.enabled = true;
    c.dns.enabled = false;
    c.node.control.enabled = false;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (replies, first) = rt.block_on(async move {
        let mut node = fips::Node::new(c).unwrap();
        let (out, input) = node.enable_app_owned_tun();
        node.start().await.unwrap();
        eprintln!(
            "READY source_port=40128 destination=10.0.2.2:19284 mode={}",
            if negative { "negative" } else { "positive" }
        );
        let (stop, wait) = tokio::sync::oneshot::channel::<()>();
        let probe = async {
            // The gate must be awaited INSIDE this future, concurrently with the rx
            // loop. Awaiting it before the join stalls the node, so the phone dials
            // the underlay but never completes a session and every gated run records
            // sess 0 for reasons unrelated to the pin policy.
            if let Some(gate) = gate_arg {
                let waited = Instant::now();
                while !std::path::Path::new(&gate).exists() {
                    if waited.elapsed() > Duration::from_secs(600) {
                        panic!("gate never opened: {gate}");
                    }
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
                eprintln!("GATE_OPEN after {:?}", waited.elapsed());
            }
            let start = Instant::now();
            let mut replies = 0usize;
            let mut first: Option<Duration> = None;
            while start.elapsed() < Duration::from_secs(220) {
                out.send(outer.clone()).await.unwrap();
                while let Ok(p) = input.try_recv() {
                    if let Some(inner) = exit::unwrap(&p, &phone.octets())
                        && inner.len() >= 28 + nonce.len()
                        && inner[28..] == nonce[..]
                    {
                        replies += 1;
                        if first.is_none() {
                            first = Some(start.elapsed());
                            eprintln!("FLOW_UP after {:?}", start.elapsed());
                        }
                    }
                }
                if !negative && replies > 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            let _ = stop.send(());
            (replies, first)
        };
        let (_, r) = tokio::join!(
            node.run_rx_loop_with_shutdown(async {
                let _ = wait.await;
            }),
            probe
        );
        node.finish_shutdown().await;
        r
    });

    match first {
        Some(d) => eprintln!("REPLIES={replies} FIRST_REPLY={d:?}"),
        None => eprintln!("REPLIES=0 FIRST_REPLY=none"),
    }
    if negative {
        assert_eq!(replies, 0, "non-pinned peer received forwarded replies");
        eprintln!("PASS non-pinned authenticated peer gets no forwarding");
    } else {
        assert!(replies > 0, "pinned peer got no forwarded replies");
        eprintln!("PASS pinned peer receives forwarding");
    }
}
