//! Real TCP stack over encrypted FIPS, not a crafted SYN-only probe.
use super::phone_exit_mesh_test::node_config;
use crate::{exit, phone_exit::PhoneExit};
use smoltcp::{
    iface::{Config, Interface, SocketSet},
    phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::tcp,
    wire::{HardwareAddress, IpCidr},
};
use std::{
    collections::VecDeque,
    io::{Read, Write},
    net::{TcpListener, UdpSocket},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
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
#[test]
fn tcp_nonce_roundtrip_over_authenticated_mesh() {
    let buyer = fips::Identity::generate();
    let phone = fips::Identity::generate();
    let ba = *buyer.address().as_bytes();
    let pa = *phone.address().as_bytes();
    let nonce = format!("tcp-{}", buyer.npub()).into_bytes();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let expected = nonce.clone();
    let endpoint = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream
                        .set_read_timeout(Some(Duration::from_secs(3)))
                        .unwrap();
                    stream
                        .set_write_timeout(Some(Duration::from_secs(3)))
                        .unwrap();
                    let mut data = vec![0; expected.len()];
                    stream.read_exact(&mut data).unwrap();
                    stream.write_all(&data).unwrap();
                    return data;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline, "no TCP connection at endpoint");
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => panic!("accept: {e}"),
            }
        }
    });
    let ha = UdpSocket::bind("127.0.0.1:0").unwrap();
    let hb = UdpSocket::bind("127.0.0.1:0").unwrap();
    let ac = node_config(&buyer, ha.local_addr().unwrap().port());
    let mut bc = node_config(&phone, hb.local_addr().unwrap().port());
    bc.peers.push(fips::config::PeerConfig::new(
        buyer.npub(),
        "udp",
        ha.local_addr().unwrap().to_string(),
    ));
    drop((ha, hb));
    let protected = Arc::new(AtomicBool::new(false));
    let seen = protected.clone();
    let mut server = PhoneExit::spawn(
        true,
        Some(ba),
        pa,
        Some(Arc::new(move |_| {
            seen.store(true, Ordering::SeqCst);
                    true
        })),
        1280,
    )
    .unwrap();
    let mut wire = Wire::default();
    let mut cfg = Config::new(HardwareAddress::Ip);
    cfg.random_seed = 42;
    let mut iface = Interface::new(cfg, &mut wire, smoltcp::time::Instant::from_millis(0));
    iface.update_ip_addrs(|ips| {
        ips.push(IpCidr::new(exit::inner_ipv4(&ba).into(), 0))
            .unwrap();
    });
    let mut sockets = SocketSet::new(vec![]);
    let handle = sockets.add(tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; 4096]),
        tcp::SocketBuffer::new(vec![0; 4096]),
    ));
    sockets
        .get_mut::<tcp::Socket>(handle)
        .connect(
            iface.context(),
            (std::net::Ipv4Addr::LOCALHOST, port),
            40124,
        )
        .unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let received = rt.block_on(async {
        let mut a = fips::Node::new(ac).unwrap();
        let mut b = fips::Node::new(bc).unwrap();
        let (ao, ai) = a.enable_app_owned_tun();
        let (bo, bi) = b.enable_app_owned_tun();
        a.start().await.unwrap();
        b.start().await.unwrap();
        let (sa, ra) = tokio::sync::oneshot::channel::<()>();
        let (sb, rb) = tokio::sync::oneshot::channel::<()>();
        let exercise = async {
            let start = Instant::now();
            let mut sent = 0;
            let mut received = vec![];
            while start.elapsed() < Duration::from_secs(12) {
                while let Ok(p) = bi.try_recv() {
                    assert!(server.submit(&p), "TCP packet refused");
                }
                while let Some(p) = server.reply() {
                    bo.send(p).await.unwrap();
                }
                while let Ok(p) = ai.try_recv() {
                    if let Some(inner) = exit::unwrap(&p, &pa) {
                        wire.rx.push_back(inner.to_vec());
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
                    sock.recv(|bytes| {
                        received.extend_from_slice(bytes);
                        (bytes.len(), ())
                    })
                    .unwrap();
                }
                while let Some(p) = wire.tx.pop_front() {
                    ao.send(exit::wrap(&p, &ba, &pa)).await.unwrap();
                }
                if received.len() >= nonce.len() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let _ = sa.send(());
            let _ = sb.send(());
            received
        };
        let (_, _, received) = tokio::join!(
            a.run_rx_loop_with_shutdown(async {
                let _ = ra.await;
            }),
            b.run_rx_loop_with_shutdown(async {
                let _ = rb.await;
            }),
            exercise
        );
        a.finish_shutdown().await;
        b.finish_shutdown().await;
        received
    });
    assert!(server.stop());
    let delivered = endpoint.join().expect("TCP endpoint failed");
    assert_eq!(delivered, nonce);
    assert_eq!(received, nonce);
    assert!(protected.load(Ordering::SeqCst));
}
