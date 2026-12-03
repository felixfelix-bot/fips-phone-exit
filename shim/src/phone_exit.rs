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
        let (tx, replies) = mpsc::channel();
        let enabled = enabled && ours[0] == 0xfd && peer.is_some_and(|p| p[0] == 0xfd && p != ours);
        let running = Arc::new(AtomicBool::new(enabled));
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
        let mut inner = inner.to_vec();
        exit::clamp_mss(&mut inner, exit::MSS_IPV4);
        self.input.try_send(inner).is_ok()
    }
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
    fn valid_admitted_and_stop_revokes() {
        let mut s = PhoneExit::spawn(true, Some(addr(1)), addr(2), None, 1280).unwrap();
        assert!(s.submit(&request()));
        assert!(s.stop());
        assert!(!s.submit(&request()));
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
