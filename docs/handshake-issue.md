# A phone exit does not complete a session with a host peer

Reported against the phone-exit demo APK built from `fips` 0.6.0-dev (`8b8433a`),
on an Android 14 x86_64 emulator. Written up because the host side of the exchange has
been measured exhaustively and the remaining fault is inside the phone's node.

## What works

A completed session forwards correctly. With `sess=1` on the phone:

```
phone:   peers=3 sess=1 recv=91 deliv=91 orig=45 noroute=0 decerr=0
harness: SEND inner=1..9 wrapped_len=92, 71-byte TCP roundtrip delivered
```

So the exit path, the pin, the address derivation and the forwarding model are all
sound. This is not a report that the prototype does not work.

## What fails

On a host peer dialling the phone, the phone's node accepts the link and the tree, then
never answers the session initiation:

```
INFO  handshake: Connection promoted to active peer peer=npub19qcd...0gl4 direction=inbound
DEBUG session:   Session initiation started dest=npub19qcd...0gl4
DEBUG rekey:     Session setup got no answer within the handshake timeout
INFO  rekey:     Session handshake timed out, removing dest=... why=OpeningFailed
```

Repeating every 30 s. On the phone side the peer is present and the app is alive and
announcing (`Received FilterAnnounce ... tree_peer=true tree_role=parent`), but
`session_count` stays 0 and `forwarding.received_packets` stays 0 — nothing reaches the
exit's input.

## What has been excluded, by measurement rather than argument

- **Path and addressing.** `tcpdump` on loopback shows handshake-shaped packets in both
  directions (114/69, 264/168) and 1071-byte payloads. A datagram sent from inside the
  emulator to `10.0.2.2` reaches a socket bound to `127.0.0.1`, so the host alias works.
- **Address derivation.** `exit::inner_ipv4` reproduces exactly the `100.79.128.95` the
  phone publishes on `tun0`, so the two sides use the same scheme.
- **ACL.** The bench host's `/etc/fips/peers.deny` contains `ALL`, which rejects the
  phone with `decision=denylist match` when the host node is started normally. Under the
  isolated runner the phone is admitted and `peers` rises 2 → 3. The ACL is a bench
  artefact, not the cause.
- **Tree participation.** `Parent switched ... new_parent=npub19qcd...0gl4 depth=4` — the
  phone is accepted as a parent within 14 s of the dial.
- **The session layer in general.** Two plain `fips` nodes of the same revision, run
  under the same isolation with each other as static peers, promote and form a tree in
  ~35 s. So sessions work on this host between ordinary nodes.
- **Device readiness.** Added a readiness assertion (`link_count >= 1`, state running)
  before dialling. The next run still failed, so coarse readiness is not the differentiator.
- **Static peer seeding of the phone npub on the harness.** Tried; it made discovery
  worse (`peers` went 1 → 0) and is refuted.

- **Dual interfaces / source-address flapping.** The emulator has `eth0 10.0.2.15` and
  `wlan0 10.0.2.16`, both routed to `10.0.2.2`, so a peer could in principle learn two
  different sources. A capture shows a single source port across a whole run (122 replies
  to one port), so the app is not flapping interfaces. Not the cause.

## Correction: the session does establish, and the exit does forward

Reading the phone's logcat (tag `fips` — the shim routes the Rust logger there, which
this investigation missed for several rounds) shows the session succeeding:

```
INFO handshake: Peer promoted to active peer=npub1vgwm...wr3y
INFO session:   Session established (responder, XK) src=npub1vgwm...wr3y
```

and the phone's own counters confirm real forwarding:

```
peers=3 sess=0 recv=91 deliv=91 orig=47 noroute=0 decerr=0
```

91 packets received, 91 delivered. So the earlier report of "OpeningFailed, never
establishes" describes only the runs where it fails — and the failures are not universal.
`Session established (responder, XK)` means this side is the XK *responder*: the phone
answers the harness. The rate-limiter hypothesis above is therefore not the general case
and should be treated as unconfirmed.

What still fails in these runs is the **return** path, and the counters say why if read
carefully.

`delivered_packets` is incremented by `record_delivered` in the node's *dataplane
forwarding* path — it counts packets written to the local TUN, not packets forwarded over
the mesh. So `recv=91 deliv=91` means the phone took 91 inner packets and delivered them
locally. It does not mean 91 replies went back to the harness.

That matches the harness's view exactly: `INNER_PACKETS=9 BYTES=0`, with only unrelated
ICMPv6 from a third node. The harness never receives an IPIP packet from the phone in
these runs.

The likely reason is the inner destination the harness chooses. It addresses its TCP
connection to `10.0.2.2:19284`, and `10.0.2.2` is the *emulator's* host alias — inside
the phone that name resolves to the phone's own side of the NAT, so the exit delivers
locally instead of treating this as a flow to be forwarded out. The endpoint on the host
therefore never sees a connection.

That is a defect in the harness's choice of inner destination, not in the exit.

## Three distinct failure shapes, now separable by the phone's own log

With logcat readable, the runs stop looking alike. Observed so far, all with the same
binary and configuration:

1. **Session establishes and the exit delivers locally.**
   `Session established (responder, XK)` then `recv=91 deliv=91`. The exit wrote packets
   to its own TUN; nothing came back to the test. This is the harness's inner destination
   pointing at `10.0.2.2`, which inside the phone means "local".
2. **Peer promoted, no session at all.** The phone logs
   `Peer promoted to active peer=npub1j4mv...0t9n` and never logs a session event — no
   `Session established`, no `OpeningFailed`. The harness meanwhile retries
   `Session initiation started` every 60 s and forwards nothing.
3. **Session initiation times out.** The harness-side trace shows
   `Session setup got no answer within the handshake timeout` /
   `why=OpeningFailed`.

Shape 2 is new and is the one that produced the most recent `sess=0 recv=0` readings. It
is not the same as shape 3: in shape 3 the phone declines; in shape 2 the phone never
reaches the session layer at all despite promoting the peer.

Any single explanation that covers all three has not been found, and earlier parts of
this note that treat the failures as one phenomenon should be read with that in mind.

## The admission rule, read from the code

`PhoneExit::submit` is the gate every inner packet passes, and it rejects on an IP header
check:

```rust
if packet.len() != 40 + inner.len()
    || inner[12..16] != exit::inner_ipv4(&peer).octets()   // source must be the buyer
    || u16::from_be_bytes([inner[6], inner[7]]) & 0x3fff != 0   // fragments out
    || !matches!(inner[9], 6 | 17)                              // TCP or UDP only
```

The source check is on bytes 12..16 — the **source** address, which must equal the
address derived from the buyer's own key. That is the anti-spoofing rule, and the unit
test `replies_only_to_pinned_inner_destination` asserts it directly: a packet from
`127.0.0.1` gets `None`.

So the rule the harness must satisfy is: send from `exit::inner_ipv4(&own_key)`. The
harness does bind that address. What it does not do is get a reply back, because the
**destination** it stamps on the packet is `10.0.2.2`, and the exit forwards on the
strength of where it sends, not what it accepts — the accepted packet is written to the
exit's TUN with its original destination intact, and `10.0.2.2` from inside the phone is
the phone's own side of the emulator NAT.

That is why `delivered_packets` rises while nothing reaches the host: the packet is
accepted, admitted, written to `tun0`, and delivered locally to `10.0.2.2`.

## What has not been determined

Why the phone does not answer a session initiated *towards* it from a host peer, when
the same phone completes a session with a plain node in the runs that work.

Two observations that may be relevant, neither proven:

- The failing runs show `MMP link metrics ... tx_pkts=128 rx_pkts=33` followed by
  `link dead timeout basis_age_ms=30312` — the harness sends far more than it receives.
- `bloom ... overlap` differs between a passing run (0.200) and a failing one (0.400).

## Measurement caveats that cost time

- The app's control socket only exists while the VPN service is running. A status read
  returning nothing means the tunnel is down, not that the mesh is idle.
- The emulator died three times under this workload; after a restart the app has no
  control socket until the VPN is started again. Several "failures" were that.
- `sudo -n unshare` in the isolated runner strips the environment, so gate and peer
  values must be passed as arguments, not environment variables.
- fips logs nothing below `info` unless a subscriber is initialised; the harness was
  discarding every handshake decision until one was added.

## The most likely mechanism, from reading the code

`handle_session_setup` on the receiving side has several silent early returns, and every
one of them logs at `debug` — which the app does not surface by default. The one that
fits the observed pattern is the per-link-peer rate limiter:

```rust
if !self.setup_rate_limiter.try_admit(link_peer, class, self.setup_now()) {
    debug!(... "Session setup rate limited" ...);
    return;                    // no reply, no error to the sender
}
```

A rejected setup sends nothing back, which is exactly what the initiating side reports:
`Session setup got no answer within the handshake timeout`, then `OpeningFailed`.

This would explain the shape of the intermittency too: a fresh device answers, and a
device that has absorbed several dial/teardown cycles — each one spending tokens against
the same link peer — starts having its setups dropped. That matches the observation that
the first run after an emulator restart succeeds and later runs do not.

It is also consistent with `admit_new_session` and the pending-destination cap, which
sit immediately above the limiter and share its silent-return shape.

**Not proven, and the reason is worth recording.** The logs that would confirm or refute
it are produced: the shim buffers them (`logbuf`) and exposes them through a JNI call
(`recent_logs(max)`). But that call is reachable only from the app's own Java code — it
is not on the control socket, and the Diagnostics tab shows sessions and mDNS peers, not
the Rust log. So neither the control channel nor `adb` can read them from outside the
app. Confirming this needs either a one-line addition that serves the log buffer over the
control socket, or a real device where the Rust logger can be attached directly.

## One useful discovery about debugging this without rebuilding

The app has a log-level selector: **Settings → Advanced → Logging → Log level**, default
`info`. It is far down the Settings page, below Inbound firewall and Performance, and
Advanced must be expanded to reach it. That is the legitimate way to enable `debug` —
editing the shared pref from outside is overwritten when the app flushes its own settings.

This investigation reached the selector but could not actuate it through `adb input tap`:
taps on the field and arrow had no effect and no popup appeared, even though the same
input method scrolls the page and navigates the app. A human with a physical device can
set it to `debug`, run the reproduction once, then `adb logcat -d -s fips` will contain
the per-session rejection messages that are absent at `info`.

That is the cheapest next measurement. It needs no code change and no rebuild.

## What would settle it

Instrumentation inside the phone's session state machine between "peer promoted" and
"session established", or an equivalent trace on a real device. That is upstream code,
so this note exists rather than a patch.

## A design constraint that blocks testing over TCP transport

Worth recording because it shapes how this can be tested, and because it is deliberate
rather than a bug.

The app's `ConfigStore.RETIRED_KEYS` deletes `tcp_bind` on first run, with a comment
explaining the intent: the app no longer exposes transports in Settings, uses fips's
built-in defaults, and drops stale keys because "a stale value would otherwise keep taking
effect with no UI left to change it". `peer_transport` is still a live key, but it only
selects the transport used to *dial* the configured peer; it does not make the node bind a
TCP listener. `shim/src/config.rs` sets `config.transports.udp` unconditionally and adds
TCP only when `tcp_bind` is non-empty, which the app guarantees it never is.

Consequence: an installed demo build speaks UDP only. That matters for measurement because
an emulator's user-mode NAT sits in the UDP path and can drop traffic the host sends to the
guest, which makes a host-side test harness look like a broken exit. Running the same leg
over fips TCP avoids that entirely, since `adb reverse` carries TCP and nothing crosses the
NAT — but it cannot be done without a build that does not retire `tcp_bind`.

If a TCP-transport option is ever wanted for diagnosis (not for production), the smallest
change is a debug-only override honoured before `RETIRED_KEYS` runs. Nothing here argues it
should be exposed to users.
