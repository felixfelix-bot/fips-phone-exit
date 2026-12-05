//! Experimental single-peer exit server. Not wired into the Android UI yet.
use crate::{SocketProtect, exit, forward::Forwarder};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
    mpsc,
};

pub struct PhoneExit {
    ours: [u8; 16],
    peer: Option<[u8; 16]>,
    running: Arc<AtomicBool>,
    input: tokio::sync::mpsc::Sender<Vec<u8>>,
    replies: mpsc::Receiver<Vec<u8>>,
    forwarder: Option<Forwarder>,
    // Demo lifetime budget: at most 64 distinct flows until restart/revoke.
    flows: std::sync::Mutex<std::collections::HashSet<[u8; 9]>>,
}
impl PhoneExit {
    pub fn spawn(
        enabled: bool,
        peer: Option<[u8; 16]>,
        ours: [u8; 16],
        protect: Option<SocketProtect>,
        mtu: u16,
    ) -> std::io::Result<Self> {
        let (input, rx) = tokio::sync::mpsc::channel(64);
        let (tx, replies) = mpsc::sync_channel(64);
        let enabled = enabled && ours[0] == 0xfd && peer.is_some_and(|p| p[0] == 0xfd && p != ours);
        let running = Arc::new(AtomicBool::new(enabled));
        // Phone-exit egress requires positive protection evidence. Other
        // forwarder users retain their existing optional-hook semantics.
        let protect = Some(protect.unwrap_or_else(|| Arc::new(|_| false)));
        let forwarder = if enabled {
            Some(Forwarder::spawn(
                rx,
                tx,
                protect,
                running.clone(),
                mtu.min(1240),
                None,
            )?)
        } else {
            None
        };
        Ok(Self {
            ours,
            peer,
            running,
            input,
            replies,
            forwarder,
            flows: Default::default(),
        })
    }
    /// Call ONLY on authenticated mesh delivery, never raw underlay input.
    /// Source authenticity is supplied by FIPS; this layer applies authorization.
    pub fn submit(&self, packet: &[u8]) -> bool {
        if !self.running.load(Ordering::Acquire)
            || packet.len() > 1280
            || packet.len() < 60
            || packet[24..40] != self.ours
        {
            return false;
        }
        let Some(peer) = self.peer else {
            return false;
        };
        let Some(inner) = exit::unwrap(packet, &peer) else {
            return false;
        };
        if packet.len() != 40 + inner.len()
            || inner[12..16] != exit::inner_ipv4(&peer).octets()
            || u16::from_be_bytes([inner[6], inner[7]]) & 0x3fff != 0
            || !matches!(inner[9], 6 | 17)
        {
            return false;
        }
        let ihl = usize::from(inner[0] & 15) * 4;
        if ihl < 20 || inner.len() < ihl + 8 { return false; }
        let mut key = [0; 9];
        key[0] = inner[9];
        key[1..5].copy_from_slice(&inner[16..20]);
        key[5..9].copy_from_slice(&inner[ihl..ihl + 4]);
        let mut flows = self.flows.lock().unwrap();
        if !flows.contains(&key) && flows.len() >= 64 { return false; }
        flows.insert(key);
        let mut inner = inner.to_vec();
        exit::clamp_mss(&mut inner, exit::MSS_IPV4);
        self.input.try_send(inner).is_ok()
    }
    pub fn enabled(&self) -> bool { self.running.load(Ordering::Acquire) }
    pub fn reply(&self) -> Option<Vec<u8>> {
        if !self.running.load(Ordering::Acquire) {
            return None;
        }
        let peer = self.peer?;
        let inner = self.replies.try_recv().ok()?;
        if inner.len() < 20
            || inner.len() > 1240
            || inner[0] >> 4 != 4
            || inner[16..20] != exit::inner_ipv4(&peer).octets()
        {
            return None;
        }
        Some(exit::wrap(&inner, &self.ours, &peer))
    }
    pub fn stop(&mut self) -> bool {
        self.running.store(false, Ordering::Release);
        self.forwarder.take().is_none_or(Forwarder::join)
    }
}
impl Drop for PhoneExit {
    fn drop(&mut self) {
        self.stop();
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn addr(n: u8) -> [u8; 16] {
        let mut a = [0; 16];
        a[0] = 0xfd;
        a[3] = n;
        a
    }
    fn inner(src: [u8; 4], dst: [u8; 4]) -> Vec<u8> {
        let mut p = vec![0; 28];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&28u16.to_be_bytes());
        p[8] = 64;
        p[9] = 17;
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p[20..22].copy_from_slice(&12345u16.to_be_bytes());
        p[22..24].copy_from_slice(&9u16.to_be_bytes());
        p[24..26].copy_from_slice(&8u16.to_be_bytes());
        p
    }
    fn request() -> Vec<u8> {
        exit::wrap(
            &inner(exit::inner_ipv4(&addr(1)).octets(), [1, 1, 1, 1]),
            &addr(1),
            &addr(2),
        )
    }
    #[test]
    fn protected_udp_loopback_and_shutdown() {
        use std::{net::UdpSocket, time::{Duration, Instant}};
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let protected = Arc::new(AtomicBool::new(false));
        let observed = protected.clone();
        let hook: SocketProtect = Arc::new(move |fd| {
            assert!(unsafe { libc::fcntl(fd, libc::F_GETFD) } >= 0);
            observed.store(true, Ordering::SeqCst);
                    true
        });
        let mut s = PhoneExit::spawn(true, Some(addr(1)), addr(2), Some(hook), 1280).unwrap();
        let mut ip = inner(exit::inner_ipv4(&addr(1)).octets(), [127,0,0,1]);
        ip.extend_from_slice(b"phone-exit");
        let len = ip.len() as u16;
        ip[2..4].copy_from_slice(&len.to_be_bytes());
        ip[22..24].copy_from_slice(&socket.local_addr().unwrap().port().to_be_bytes());
        ip[24..26].copy_from_slice(&(len - 20).to_be_bytes());
        let request = exit::wrap(&ip, &addr(1), &addr(2));
        assert!(s.submit(&request));
        let mut buf = [0;128];
        let (n, from) = socket.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"phone-exit");
        assert!(protected.load(Ordering::SeqCst));
        socket.send_to(&buf[..n], from).unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        let reply = loop {
            if let Some(p) = s.reply() { break p; }
            assert!(Instant::now() < deadline, "forwarder reply timeout");
            std::thread::sleep(Duration::from_millis(5));
        };
        assert_eq!(&reply[8..24], &addr(2));
        assert_eq!(&reply[24..40], &addr(1));
        let inner = exit::unwrap(&reply, &addr(2)).unwrap();
        assert_eq!(&inner[28..], b"phone-exit");
        assert!(s.stop());
        assert!(!s.submit(&request));
        assert!(s.reply().is_none());
        assert!(s.stop());
    }
    #[test]
    fn failed_protection_never_sends_udp_payload() {
        assert_udp_protection_refused(false);
    }
    #[test]
    fn absent_protection_never_sends_udp_payload() {
        assert_udp_protection_refused(true);
    }
    fn assert_udp_protection_refused(absent: bool) {
        use std::{net::UdpSocket, time::Duration};
        let endpoint = UdpSocket::bind("127.0.0.1:0").unwrap();
        endpoint.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let called = Arc::new(AtomicBool::new(false));
        let seen = called.clone();
        let hook: SocketProtect = Arc::new(move |_| {
            seen.store(true, Ordering::SeqCst);
            false
        });
        let mut server = PhoneExit::spawn(true, Some(addr(1)), addr(2), if absent { None } else { Some(hook) }, 1280).unwrap();
        let mut ip = inner(exit::inner_ipv4(&addr(1)).octets(), [127,0,0,1]);
        ip.extend_from_slice(b"must-not-egress");
        let len = ip.len() as u16;
        ip[2..4].copy_from_slice(&len.to_be_bytes());
        ip[22..24].copy_from_slice(&endpoint.local_addr().unwrap().port().to_be_bytes());
        ip[24..26].copy_from_slice(&(len - 20).to_be_bytes());
        assert!(server.submit(&exit::wrap(&ip, &addr(1), &addr(2))));
        let error = endpoint.recv_from(&mut [0;128]).expect_err("failed protection leaked UDP payload");
        assert!(matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut));
        if !absent { assert!(called.load(Ordering::SeqCst), "request never reached protection boundary"); }
        assert!(server.reply().is_none());
        assert!(server.stop());
    }

    #[test]
    fn valid_admitted_and_stop_revokes() {
        let mut s = PhoneExit::spawn(true, Some(addr(1)), addr(2), None, 1280).unwrap();
        assert!(s.submit(&request()));
        assert!(s.stop());
        assert!(!s.submit(&request()));
    }
    #[test]
    fn flow_budget_is_bounded() {
        let s = PhoneExit::spawn(true, Some(addr(1)), addr(2), None, 1280).unwrap();
        for port in 0u16..65 {
            let mut p = request();
            p[60..62].copy_from_slice(&port.to_be_bytes());
            let admitted = s.submit(&p);
            if port == 64 { assert!(!admitted); }
        }
        assert_eq!(s.flows.lock().unwrap().len(), 64);
    }
    #[test]
    fn disabled_and_empty_allowlist_refuse() {
        for (on, peer) in [(false, Some(addr(1))), (true, None), (true, Some([0; 16]))] {
            let s = PhoneExit::spawn(on, peer, addr(2), None, 1280).unwrap();
            assert!(!s.submit(&request()));
        }
    }
    #[test]
    fn wrong_peer_source_destination_and_fragments_refused() {
        let s = PhoneExit::spawn(true, Some(addr(1)), addr(2), None, 1280).unwrap();
        for index in [8, 24, 52, 46] {
            let mut p = request();
            p[index] ^= 1;
            assert!(!s.submit(&p), "index {index}");
        }
    }
    #[test]
    fn replies_only_to_pinned_inner_destination() {
        let mut s = PhoneExit::spawn(true, Some(addr(1)), addr(2), None, 1280).unwrap();
        let (tx, rx) = mpsc::channel();
        s.replies = rx;
        let p = inner([1, 1, 1, 1], exit::inner_ipv4(&addr(1)).octets());
        tx.send(p.clone()).unwrap();
        assert_eq!(s.reply(), Some(exit::wrap(&p, &addr(2), &addr(1))));
        tx.send(inner([1, 1, 1, 1], [127, 0, 0, 1])).unwrap();
        assert_eq!(s.reply(), None);
        s.stop();
        tx.send(p).unwrap();
        assert_eq!(s.reply(), None);
    }
}
