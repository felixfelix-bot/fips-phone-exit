//! Live control test: an active forwarded flow must stop when the exit is
//! disabled. Prints only public identity and phase markers.
//!
//! Protocol: send a UDP nonce repeatedly through the Android exit. On the first
//! reply print FLOW_UP. Keep sending. The operator then disables the exit in the
//! app; the harness waits for a marker file to appear, then requires ZERO
//! replies in the following QUIET period and prints PASS.
use fips_android::exit;
use std::{
    net::Ipv6Addr,
    path::Path,
    time::{Duration, Instant},
};

fn main() {
    let mut a = std::env::args().skip(1);
    let phone: Ipv6Addr = a.next().expect("phone IPv6").parse().unwrap();
    let marker: String = a.next().expect("marker path (created when disabled)");
    let quiet = Duration::from_secs(20);
    let id = fips::Identity::generate();
    let ours = *id.address().as_bytes();
    let nonce = format!("ctl-{}", id.npub()).into_bytes();
    println!("BUYER_NPUB={}", id.npub());

    let mut ip = vec![0u8; 28 + nonce.len()];
    ip[0] = 0x45;
    let len = ip.len() as u16;
    ip[2..4].copy_from_slice(&len.to_be_bytes());
    ip[8] = 64;
    ip[9] = 17;
    ip[12..16].copy_from_slice(&exit::inner_ipv4(&ours).octets());
    ip[16..20].copy_from_slice(&[10, 0, 2, 2]);
    ip[20..22].copy_from_slice(&40126u16.to_be_bytes());
    ip[22..24].copy_from_slice(&19281u16.to_be_bytes());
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
        bind_addr: Some("127.0.0.1:19280".into()),
        ..Default::default()
    });
    c.tun.enabled = true;
    c.dns.enabled = false;
    c.node.control.enabled = false;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async move {
        let mut node = fips::Node::new(c).unwrap();
        let (out, input) = node.enable_app_owned_tun();
        node.start().await.unwrap();
        println!("READY source_port=40126 destination=10.0.2.2:19281");
        let (stop, wait) = tokio::sync::oneshot::channel::<()>();
        let probe = async {
            let started = Instant::now();
            let mut replies = 0usize;
            let mut flow_up = false;
            let mut disabled_at: Option<Instant> = None;
            let mut replies_at_disable = 0usize;
            while started.elapsed() < Duration::from_secs(180) {
                if disabled_at.is_none() && Path::new(&marker).exists() {
                    disabled_at = Some(Instant::now());
                    replies_at_disable = replies;
                    println!("MARKER_SEEN replies_so_far={replies_at_disable}");
                }
                if let Some(t) = disabled_at
                    && t.elapsed() >= quiet
                    && replies == replies_at_disable
                {
                    println!("PASS no replies for {}s after disable", quiet.as_secs());
                    break;
                }
                out.send(outer.clone()).await.unwrap();
                while let Ok(p) = input.try_recv() {
                    if let Some(inner) = exit::unwrap(&p, &phone.octets())
                        && inner.len() >= 28 + nonce.len()
                        && inner[28..] == nonce[..]
                    {
                        replies += 1;
                        if !flow_up {
                            flow_up = true;
                            println!("FLOW_UP first reply after {:?}", started.elapsed());
                        }
                    }
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            let _ = stop.send(());
            (
                flow_up,
                replies,
                disabled_at.is_some(),
                replies == replies_at_disable,
            )
        };
        let (_, (flow_up, replies, saw_marker, quiet_after)) = tokio::join!(
            node.run_rx_loop_with_shutdown(async {
                let _ = wait.await;
            }),
            probe
        );
        node.finish_shutdown().await;
        let ok = flow_up && saw_marker && quiet_after;
        println!("FLOW_UP={flow_up} total_replies={replies}");
        assert!(
            ok,
            "control not proven: flow_up={flow_up} marker={saw_marker} quiet={quiet_after}"
        );
        println!("PASS disable stops an active forwarded flow");
    });
}
