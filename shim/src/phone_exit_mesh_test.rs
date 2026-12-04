//! Host integration: real encrypted FIPS delivery -> PhoneExit -> UDP -> buyer.
//! Run under PRTA's private ACL namespace, not the host's production ACL.
use crate::{exit, phone_exit::PhoneExit};
use std::{net::UdpSocket, sync::{Arc, atomic::{AtomicBool, Ordering}}, time::Duration};

#[test]
fn authenticated_mesh_buyer_receives_forwarded_udp_reply() {
    let target = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = target.local_addr().unwrap().port();
    target.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    let echo = std::thread::spawn(move || {
        let mut buf = [0; 128];
        let (n, from) = target.recv_from(&mut buf).unwrap();
        target.send_to(&buf[..n], from).unwrap();
        buf[..n].to_vec()
    });
    let buyer = fips::Identity::generate();
    let phone = fips::Identity::generate();
    let ba = *buyer.address().as_bytes();
    let pa = *phone.address().as_bytes();
    let nonce = format!("mesh-{}", buyer.npub());
    let expected = nonce.as_bytes().to_vec();
    let mut ip = vec![0u8; 28 + expected.len()];
    ip[0] = 0x45;
    let len = ip.len() as u16;
    ip[2..4].copy_from_slice(&len.to_be_bytes());
    ip[8] = 64; ip[9] = 17;
    ip[12..16].copy_from_slice(&exit::inner_ipv4(&ba).octets());
    ip[16..20].copy_from_slice(&[127,0,0,1]);
    ip[20..22].copy_from_slice(&40123u16.to_be_bytes());
    ip[22..24].copy_from_slice(&port.to_be_bytes());
    ip[24..26].copy_from_slice(&(len - 20).to_be_bytes());
    ip[28..].copy_from_slice(&expected);
    let sum: u32 = ip[..20].chunks_exact(2).map(|p| u16::from_be_bytes([p[0],p[1]]) as u32).sum();
    let sum = (sum & 65535) + (sum >> 16);
    ip[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    let outer = exit::wrap(&ip, &ba, &pa);
    let hold_a = UdpSocket::bind("127.0.0.1:0").unwrap();
    let hold_b = UdpSocket::bind("127.0.0.1:0").unwrap();
    let ap = hold_a.local_addr().unwrap().port();
    let bp = hold_b.local_addr().unwrap().port();
    let config = |id: &fips::Identity, port| {
        let mut c = fips::Config::new();
        c.node.identity.nsec = Some(fips::identity::encode_nsec(&id.keypair().secret_key()));
        c.transports.udp = fips::config::TransportInstances::Single(fips::config::UdpConfig {
            bind_addr: Some(format!("127.0.0.1:{port}")), ..Default::default()
        });
        c.tun.enabled = true; c.dns.enabled = false; c.node.control.enabled = false;
        c
    };
    let ac = config(&buyer, ap);
    let mut bc = config(&phone, bp);
    bc.peers.push(fips::config::PeerConfig::new(buyer.npub(), "udp", format!("127.0.0.1:{ap}")));
    drop((hold_a, hold_b));
    let protected = Arc::new(AtomicBool::new(false));
    let seen = protected.clone();
    let mut server = PhoneExit::spawn(true, Some(ba), pa, Some(Arc::new(move |_| {
        seen.store(true, Ordering::SeqCst);
    })), 1280).unwrap();
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let got = rt.block_on(async {
        let mut a = fips::Node::new(ac).unwrap();
        let mut b = fips::Node::new(bc).unwrap();
        let (a_out, a_in) = a.enable_app_owned_tun();
        let (b_out, b_in) = b.enable_app_owned_tun();
        a.start().await.unwrap(); b.start().await.unwrap();
        let (sa, ra) = tokio::sync::oneshot::channel();
        let (sb, rb) = tokio::sync::oneshot::channel();
        let exercise = async {
            let end = tokio::time::Instant::now() + Duration::from_secs(12);
            let mut answer = None;
            while tokio::time::Instant::now() < end {
                a_out.send(outer.clone()).await.unwrap();
                while let Ok(packet) = b_in.try_recv() { server.submit(&packet); }
                while let Some(reply) = server.reply() { b_out.send(reply).await.unwrap(); }
                while let Ok(packet) = a_in.try_recv() {
                    if let Some(inner) = exit::unwrap(&packet, &pa) {
                        if inner.len() >= 28 && inner[28..] == expected { answer = Some(inner[28..].to_vec()); }
                    }
                }
                if answer.is_some() { break; }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            let _ = sa.send(()); let _ = sb.send(());
            answer
        };
        let (_, _, answer) = tokio::join!(
            a.run_rx_loop_with_shutdown(async { let _ = ra.await; }),
            b.run_rx_loop_with_shutdown(async { let _ = rb.await; }), exercise);
        a.finish_shutdown().await; b.finish_shutdown().await;
        answer
    });
    assert!(server.stop());
    assert_eq!(got, Some(expected.clone()), "buyer did not receive nonce over mesh");
    assert_eq!(echo.join().unwrap(), expected);
    assert!(protected.load(Ordering::SeqCst), "forwarder protect hook not called");
}
