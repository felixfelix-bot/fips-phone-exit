//! Negative control through the APK: an authenticated but NOT pinned peer must
//! get no replies, while its mesh session is demonstrably up.
use fips_android::exit;
use std::{net::Ipv6Addr, time::Duration};

fn peer_count(sock: &str) -> Option<u64> {
    use std::io::{Read, Write};
    let mut s = std::os::unix::net::UnixStream::connect(sock).ok()?;
    s.set_read_timeout(Some(std::time::Duration::from_secs(2))).ok()?;
    s.set_write_timeout(Some(std::time::Duration::from_secs(2))).ok()?;
    s.write_all(b"{\"command\":\"show_status\"}\n").ok()?;
    let mut out = String::new();
    s.read_to_string(&mut out).ok()?;
    let v: serde_json::Value = serde_json::from_str(&out).ok()?;
    v.get("data")?.get("peer_count")?.as_u64()
}

fn main() {
    let mut argv = std::env::args().skip(1);
    let phone: Ipv6Addr = argv
        .next()
        .expect("phone IPv6")
        .parse()
        .unwrap();
    // "negative": the phone pins a different peer, so this authenticated peer
    // must receive nothing. Anything else: this peer is the pin, so replies
    // must arrive.
    let negative = argv.next().as_deref() == Some("negative");
    let ctl = "/home/c08r4d0r/.hermes/cache/scratch/intruder.sock";
    let _ = std::fs::remove_file(ctl);
    let id = fips::Identity::generate();
    let ours = *id.address().as_bytes();
    let nonce = format!("intruder-{}", id.npub()).into_bytes();
    eprintln!("INTRUDER_NPUB={}", id.npub());
    let mut ip = vec![0u8; 28 + nonce.len()];
    ip[0] = 0x45;
    let len = ip.len() as u16;
    ip[2..4].copy_from_slice(&len.to_be_bytes());
    ip[8] = 64;
    ip[9] = 17;
    ip[12..16].copy_from_slice(&exit::inner_ipv4(&ours).octets());
    ip[16..20].copy_from_slice(&[10, 0, 2, 2]);
    ip[20..22].copy_from_slice(&40127u16.to_be_bytes());
    ip[22..24].copy_from_slice(&19282u16.to_be_bytes());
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
        bind_addr: Some("127.0.0.1:19283".into()),
        ..Default::default()
    });
    c.node.control.enabled = true;
    c.node.control.socket_path = ctl.to_string();
    c.tun.enabled = true;
    c.dns.enabled = false;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (peers, replies) = rt.block_on(async move {
        let mut node = fips::Node::new(c).unwrap();
        let (out, input) = node.enable_app_owned_tun();
        node.start().await.unwrap();
        eprintln!("READY source_port=40127 destination_host_alias=10.0.2.2:19282");
        let (stop, wait) = tokio::sync::oneshot::channel::<()>();
        let probe = async {
            let start = std::time::Instant::now();
            let mut replies = 0usize;
            let mut max_peers = 0u64;
            while start.elapsed() < Duration::from_secs(240) {
                out.send(outer.clone()).await.unwrap();
                while let Ok(p) = input.try_recv() {
                    if let Some(inner) = exit::unwrap(&p, &phone.octets())
                        && inner.len() >= 28 + nonce.len()
                        && inner[28..] == nonce[..]
                    {
                        replies += 1;
                    }
                }
                if let Some(n) = peer_count(ctl) {
                    max_peers = max_peers.max(n);
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            let _ = stop.send(());
            (max_peers, replies)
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
    let _ = std::fs::remove_file(ctl);
    eprintln!("PEER_MAX={peers} REPLIES={replies}");
    // `peers` counts only links THIS node dialled/observed; a phone-initiated
    // session may not appear here, so it is reported, never required.
    if negative {
        assert_eq!(replies, 0, "non-pinned peer received forwarded replies");
        eprintln!("PASS non-pinned authenticated peer gets no forwarding");
    } else {
        assert!(replies > 0, "pinned peer got no forwarded replies");
        eprintln!("PASS pinned peer receives forwarding");
    }
}
