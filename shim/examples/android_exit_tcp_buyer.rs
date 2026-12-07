//! Bounded host TCP buyer for an actual Android exit. Public identity only.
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
    let mut args = std::env::args().skip(1);
    let phone: Ipv6Addr = args.next().expect("phone IPv6").parse().unwrap();
    let dst_port: u16 = args.next().expect("destination port").parse().unwrap();
    let src_port: u16 = args.next().unwrap_or("40125".into()).parse().unwrap();
    let id = fips::Identity::generate();
    let ours = *id.address().as_bytes();
    let nonce = format!("android-tcp-{}", id.npub()).into_bytes();
    println!("BUYER_NPUB={}", id.npub());

    let mut c = fips::Config::new();
    c.node.identity.nsec = Some(fips::identity::encode_nsec(&id.keypair().secret_key()));
    c.transports.udp = fips::config::TransportInstances::Single(fips::config::UdpConfig {
        bind_addr: Some("127.0.0.1:19278".into()),
        ..Default::default()
    });
    c.tun.enabled = true;
    c.dns.enabled = false;
    c.node.control.enabled = false;

    let mut wire = Wire::default();
    let mut cfg = Config::new(HardwareAddress::Ip);
    cfg.random_seed = 7;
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
            (std::net::Ipv4Addr::new(10, 0, 2, 2), dst_port),
            src_port,
        )
        .unwrap();

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let ok = rt.block_on(async {
        let mut node = fips::Node::new(c).unwrap();
        let (out, input) = node.enable_app_owned_tun();
        node.start().await.unwrap();
        println!("READY port=19278 destination=10.0.2.2:{dst_port} source_port={src_port}");
        let (stop, wait) = tokio::sync::oneshot::channel::<()>();
        let probe = async {
            let mut sent = 0;
            let mut got: Vec<u8> = vec![];
            let end = Instant::now() + Duration::from_secs(240);
            while Instant::now() < end {
                while let Ok(p) = input.try_recv() {
                    if let Some(inner) = exit::unwrap(&p, &phone.octets()) {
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
                    sock.recv(|b| {
                        got.extend_from_slice(b);
                        (b.len(), ())
                    })
                    .unwrap();
                }
                while let Some(p) = wire.tx.pop_front() {
                    out.send(exit::wrap(&p, &ours, &phone.octets()))
                        .await
                        .unwrap();
                }
                if got.len() >= nonce.len() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let _ = stop.send(());
            got
        };
        let (_, got) = tokio::join!(
            node.run_rx_loop_with_shutdown(async {
                let _ = wait.await;
            }),
            probe
        );
        node.finish_shutdown().await;
        got
    });
    assert_eq!(ok, nonce, "no matching TCP nonce through Android exit");
    println!("PASS authenticated Android TCP roundtrip");
}
