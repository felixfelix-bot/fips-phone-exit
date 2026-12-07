//! Bounded host buyer for an actual Android exit. Prints only public identity.
use fips_android::exit;
use std::{net::Ipv6Addr, time::Duration};
fn main() {
    let phone: Ipv6Addr = std::env::args()
        .nth(1)
        .expect("phone IPv6 required")
        .parse()
        .unwrap();
    let id = fips::Identity::generate();
    let ours = *id.address().as_bytes();
    let nonce = format!("android-exit-{}", id.npub()).into_bytes();
    println!("BUYER_NPUB={}", id.npub());
    let mut c = fips::Config::new();
    c.node.identity.nsec = Some(fips::identity::encode_nsec(&id.keypair().secret_key()));
    c.transports.udp = fips::config::TransportInstances::Single(fips::config::UdpConfig {
        bind_addr: Some("127.0.0.1:19276".into()),
        ..Default::default()
    });
    c.tun.enabled = true;
    c.dns.enabled = false;
    c.node.control.enabled = false;
    let mut ip = vec![0u8; 28 + nonce.len()];
    ip[0] = 0x45;
    let len = ip.len() as u16;
    ip[2..4].copy_from_slice(&len.to_be_bytes());
    ip[8] = 64;
    ip[9] = 17;
    ip[12..16].copy_from_slice(&exit::inner_ipv4(&ours).octets());
    ip[16..20].copy_from_slice(&[10, 0, 2, 2]);
    ip[20..22].copy_from_slice(&40123u16.to_be_bytes());
    ip[22..24].copy_from_slice(&19277u16.to_be_bytes());
    ip[24..26].copy_from_slice(&(len - 20).to_be_bytes());
    ip[28..].copy_from_slice(&nonce);
    let sum: u32 = ip[..20]
        .chunks_exact(2)
        .map(|p| u16::from_be_bytes([p[0], p[1]]) as u32)
        .sum();
    ip[10..12].copy_from_slice(&(!(((sum & 65535) + (sum >> 16)) as u16)).to_be_bytes());
    let outer = exit::wrap(&ip, &ours, &phone.octets());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let ok = rt.block_on(async {
        let mut node = fips::Node::new(c).unwrap();
        let (out, input) = node.enable_app_owned_tun();
        node.start().await.unwrap();
        println!("READY port=19276 destination=10.0.2.2:19277");
        let (stop, wait) = tokio::sync::oneshot::channel::<()>();
        let probe = async {
            let end = tokio::time::Instant::now() + Duration::from_secs(240);
            let mut ok = false;
            while tokio::time::Instant::now() < end {
                out.send(outer.clone()).await.unwrap();
                while let Ok(p) = input.try_recv() {
                    if let Some(inner) = exit::unwrap(&p, &phone.octets()) {
                        if inner.len() == 28 + nonce.len() && inner[28..] == nonce {
                            ok = true;
                        }
                    }
                }
                if ok {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            let _ = stop.send(());
            ok
        };
        let (_, ok) = tokio::join!(
            node.run_rx_loop_with_shutdown(async {
                let _ = wait.await;
            }),
            probe
        );
        node.finish_shutdown().await;
        ok
    });
    assert!(ok, "no matching nonce returned through Android exit");
    println!("PASS authenticated Android UDP roundtrip");
}
