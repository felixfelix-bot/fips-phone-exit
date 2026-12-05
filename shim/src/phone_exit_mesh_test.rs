//! Host integration: real encrypted FIPS delivery -> PhoneExit -> UDP -> buyer.
//! Run under PRTA's private ACL namespace, not the host's production ACL.
use crate::{exit, phone_exit::PhoneExit};
use std::{
    net::UdpSocket,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

/// A UDP echo endpoint the exit forwards to. Returns what it echoed.
fn echo(endpoint: UdpSocket) -> std::thread::JoinHandle<Option<Vec<u8>>> {
    endpoint
        .set_read_timeout(Some(Duration::from_secs(12)))
        .unwrap();
    std::thread::spawn(move || {
        let mut buf = [0; 128];
        let (n, from) = endpoint.recv_from(&mut buf).ok()?;
        endpoint.send_to(&buf[..n], from).ok()?;
        Some(buf[..n].to_vec())
    })
}

/// An IPv4/UDP datagram with a correct header checksum.
fn datagram(src: [u8; 4], dst: [u8; 4], port: u16, payload: &[u8]) -> Vec<u8> {
    let mut ip = vec![0u8; 28 + payload.len()];
    ip[0] = 0x45;
    let len = ip.len() as u16;
    ip[2..4].copy_from_slice(&len.to_be_bytes());
    ip[8] = 64;
    ip[9] = 17;
    ip[12..16].copy_from_slice(&src);
    ip[16..20].copy_from_slice(&dst);
    ip[20..22].copy_from_slice(&40123u16.to_be_bytes());
    ip[22..24].copy_from_slice(&port.to_be_bytes());
    ip[24..26].copy_from_slice(&(len - 20).to_be_bytes());
    ip[28..].copy_from_slice(payload);
    let sum: u32 = ip[..20]
        .chunks_exact(2)
        .map(|p| u16::from_be_bytes([p[0], p[1]]) as u32)
        .sum();
    let sum = (sum & 0xffff) + (sum >> 16);
    ip[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    ip
}

pub(super) fn node_config(id: &fips::Identity, port: u16) -> fips::Config {
    let mut c = fips::Config::new();
    c.node.identity.nsec = Some(fips::identity::encode_nsec(&id.keypair().secret_key()));
    c.transports.udp = fips::config::TransportInstances::Single(fips::config::UdpConfig {
        bind_addr: Some(format!("127.0.0.1:{port}")),
        ..Default::default()
    });
    c.tun.enabled = true;
    c.dns.enabled = false;
    c.node.control.enabled = false;
    c
}

struct Attempt {
    buyer_received: Option<Vec<u8>>,
    exit_received: Option<Vec<u8>>,
    protect_called: bool,
}

/// Two real FIPS nodes; `sender` dials `phone`. A packet wrapped by `sender`
/// is delivered to `PhoneExit`, which pins `pinned` as its authorised peer.
fn attempt(
    sender: &fips::Identity,
    pinned: &fips::Identity,
    phone: &fips::Identity,
    enabled: bool,
    window: Duration,
) -> Attempt {
    let endpoint = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = endpoint.local_addr().unwrap().port();
    let echoed = echo(endpoint);

    let sender_addr = *sender.address().as_bytes();
    let pinned_addr = *pinned.address().as_bytes();
    let phone_addr = *phone.address().as_bytes();
    let payload = format!("nonce-{}", sender.npub()).into_bytes();
    let outer = exit::wrap(
        &datagram(
            exit::inner_ipv4(&pinned_addr).octets(),
            [127, 0, 0, 1],
            port,
            &payload,
        ),
        &sender_addr,
        &phone_addr,
    );

    // Reserve ports, then release them so the nodes can bind.
    let ha = UdpSocket::bind("127.0.0.1:0").unwrap();
    let hb = UdpSocket::bind("127.0.0.1:0").unwrap();
    let (pa, pb) = (
        ha.local_addr().unwrap().port(),
        hb.local_addr().unwrap().port(),
    );
    let sender_cfg = node_config(sender, pa);
    let mut phone_cfg = node_config(phone, pb);
    phone_cfg.peers.push(fips::config::PeerConfig::new(
        sender.npub(),
        "udp",
        format!("127.0.0.1:{pa}"),
    ));
    drop((ha, hb));

    let protect_called = Arc::new(AtomicBool::new(false));
    let observed = protect_called.clone();
    let hook: crate::SocketProtect = Arc::new(move |_| {
        observed.store(true, Ordering::SeqCst);
                    true
    });
    let mut server = PhoneExit::spawn(enabled, Some(pinned_addr), phone_addr, Some(hook), 1280)
        .expect("exit spawns");

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let buyer_received = rt.block_on(async {
        let mut a = fips::Node::new(sender_cfg).unwrap();
        let mut b = fips::Node::new(phone_cfg).unwrap();
        let (a_out, a_in) = a.enable_app_owned_tun();
        let (b_out, b_in) = b.enable_app_owned_tun();
        a.start().await.unwrap();
        b.start().await.unwrap();
        let (stop_a, wait_a) = tokio::sync::oneshot::channel::<()>();
        let (stop_b, wait_b) = tokio::sync::oneshot::channel::<()>();
        let exercise = async {
            let end = tokio::time::Instant::now() + window;
            let mut answer = None;
            let mut mesh_deliveries = 0;
            while tokio::time::Instant::now() < end {
                a_out.send(outer.clone()).await.unwrap();
                while let Ok(packet) = b_in.try_recv() {
                    assert_eq!(packet, outer, "authenticated delivery changed packet");
                    mesh_deliveries += 1;
                    server.submit(&packet);
                }
                while let Some(reply) = server.reply() {
                    b_out.send(reply).await.unwrap();
                }
                while let Ok(packet) = a_in.try_recv() {
                    if let Some(inner) = exit::unwrap(&packet, &phone_addr)
                        && inner.len() >= 28 + payload.len()
                        && inner[28..] == payload[..]
                    {
                        answer = Some(inner[28..].to_vec());
                    }
                }
                if answer.is_some() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            assert!(
                mesh_deliveries > 0,
                "negative control had no live mesh delivery"
            );
            let _ = stop_a.send(());
            let _ = stop_b.send(());
            answer
        };
        let (_, _, answer) = tokio::join!(
            a.run_rx_loop_with_shutdown(async {
                let _ = wait_a.await;
            }),
            b.run_rx_loop_with_shutdown(async {
                let _ = wait_b.await;
            }),
            exercise
        );
        a.finish_shutdown().await;
        b.finish_shutdown().await;
        answer
    });

    assert!(server.stop());
    Attempt {
        buyer_received,
        exit_received: echoed.join().unwrap(),
        protect_called: protect_called.load(Ordering::SeqCst),
    }
}

#[test]
fn authenticated_mesh_buyer_receives_forwarded_udp_reply() {
    let buyer = fips::Identity::generate();
    let phone = fips::Identity::generate();
    let got = attempt(&buyer, &buyer, &phone, true, Duration::from_secs(12));
    let expected = format!("nonce-{}", buyer.npub()).into_bytes();
    assert_eq!(
        got.exit_received,
        Some(expected.clone()),
        "exit did not reach the UDP endpoint"
    );
    assert_eq!(
        got.buyer_received,
        Some(expected),
        "buyer did not receive the reply through the mesh"
    );
    assert!(got.protect_called, "forwarder did not protect its socket");
}

/// A different authenticated node that writes the pinned buyer's inner source
/// must not be forwarded: authenticity comes from the mesh session, not from
/// the IPv4 header the far side chose.
#[test]
fn authenticated_non_buyer_cannot_spoof_the_pinned_source() {
    let buyer = fips::Identity::generate();
    let impostor = fips::Identity::generate();
    let phone = fips::Identity::generate();
    let got = attempt(&impostor, &buyer, &phone, true, Duration::from_secs(4));
    assert_eq!(
        got.exit_received, None,
        "spoofed source reached the UDP endpoint"
    );
    assert_eq!(got.buyer_received, None, "impostor received a reply");
}

#[test]
fn disabled_exit_forwards_nothing_over_a_live_session() {
    let buyer = fips::Identity::generate();
    let phone = fips::Identity::generate();
    let got = attempt(&buyer, &buyer, &phone, false, Duration::from_secs(4));
    assert_eq!(got.exit_received, None, "disabled exit still forwarded");
    assert_eq!(
        got.buyer_received, None,
        "disabled exit still delivered a reply"
    );
}
