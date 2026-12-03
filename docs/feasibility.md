# Feasibility — what "phone as exit" actually requires

**Status: evidence gathered from the existing implementations. No phone prototype
exists yet.** This document replaces guesswork with the specific constraints the
code imposes, so the experiment with fr34aky can be scoped against facts.

## The decisive asymmetry

The client side already runs **in userspace inside the app**. The exit side does
**not** — as shipped, it needs kernel privileges a normal app cannot hold.

That asymmetry is the whole feasibility question, and it is not obvious from
either project's documentation.

### The client side is already app-shaped

fips2go's tunnel is driven by an app-owned TUN fd, dup'd by a JNI shim
(`docs/how-it-works.md`, fips2go). Outbound packets are classified by a reader
thread: `fd00::/8` to the node's own processor, everything else to the
userspace forwarder. Sockets the shim dials cross JNI to
`VpnService.protect()` so they do not re-enter the tunnel.

So a phone can already *be* a mesh node, terminate a tunnel, and forward
packets between an app-owned TUN and sockets — without root.

### The exit side is container-shaped

Both existing exits need capabilities and a device node:

- `fips-exit` (fr34aky/fips-exit): `fips-exitd` takes **raw sockets for
  IP-in-IPv6 next-header 4 and 41** on the mesh side, and one TUN
  (`fipsexit0`) on the other (`docs/how-it-works.md`, `src/main.rs`). Raw
  sockets are `CAP_NET_RAW`; a TUN plus routes and NAT are `CAP_NET_ADMIN`.
  The companion script writes nftables rules for forwarding, masquerade and an
  MSS clamp.
- fips2go's own `exit-node/`: `cap_add: [NET_ADMIN, NET_RAW, NET_BIND_SERVICE,
  SETUID, SETGID]`, `no-new-privileges`, `devices: [/dev/net/tun]`
  (`exit-node/compose.yaml`).

An ordinary Android app can get a TUN through `VpnService`, but it cannot bind
raw protocol sockets for next-header 4/41, and it cannot write nftables rules or
install routes for other processes.

## Why raw sockets are used at all — and why that matters

`fips-exitd` uses raw sockets because it receives IP-in-IPv6 packets that the
kernel will not otherwise deliver to userspace: next-header 4 and 41 are not
UDP or TCP ports, so there is no socket to bind in the normal way.

**This is a choice made on a machine where the mesh ends at a kernel TUN.** On a
phone running fips2go, the mesh does *not* end at the kernel — the shim reads
mesh packets directly from the app-owned TUN fd and classifies them in
userspace.

This is not inference. `shim/src/exit.rs` already defines `IPPROTO_IPIP = 4`,
builds the outer IPv6 header itself (`IPV6_HEADER`, `HOP_LIMIT`), handles
reassembly for wrapped packets that exceed 1240 bytes, and derives the inner
`100.64.0.0/10` address from the node address. The phone's mesh stack already
speaks the exit protocol in userspace, in both directions:

> "Replies come back the same way and are unwrapped before the TUN."

What it does **not** do is the opposite role. `ExitSwitch` keeps a flow table
and admits "only replies to flows the apps opened — no port allowlist, no off
switch." That is the client's defence against a hostile exit, and it is exactly
the gate an exit role must invert: an exit must accept packets from a peer that
opened the flow, not only replies to flows the phone opened.

So a phone-exit would not need `CAP_NET_RAW` at all. It needs a second
classifier branch that inverts the flow-table rule for allow-listed peers,
reading next-header 4/41 payloads from a packet stream the app already owns.

That reduces the problem to:

1. **Forwarding** — send an authenticated peer's inner packet out the phone's
   uplink. Userspace sockets + `VpnService.protect()` already exist and are
   already used by the forwarder for the client role.
2. **Attribution** — know which peer a packet came from. The mesh's outer
   source address *is* the client's identity (fips-exit relies on exactly
   this), so this needs no new protocol.
3. **Reply routing** — map a returned packet back to the peer that owns its
   destination address, using the same `100.64.0.0/10` derivation both sides
   already implement.
4. **Policy** — the allow-list and the "clients reach the internet only" rule.
   On a phone this is enforceable in userspace at the forwarder, which is
   arguably *easier* than nftables: there is one chokepoint and no other
   process to defend against.

## What is genuinely hard on a phone

Not the packet path. These:

- **Battery and lifecycle.** Android will kill or throttle a long-running
  foreground service; a phone acting as an exit must hold a foreground service
  with a persistent notification, and Doze will still bound it. Continuous
  forwarding is a fundamentally different power profile from occasional use.
- **Uplink changes.** Wi-Fi to cellular handover invalidates protected sockets;
  the exit must re-establish without dropping peers, or must refuse rather
  than silently blackhole.
- **Data cost to the operator.** The exit pays for the peer's traffic. Any
  prototype needs a hard byte cap, not a polite one.
- **Two roles at once.** A phone can be a client of one exit and an exit for
  others. The routing-loop guard ("own npub") exists for this, but a phone
  forwarding for others while also tunnelled through an exit is a case neither
  project has tested.

## Proposed minimal experiment

Revised from the earlier scope, now that the constraint is known:

- **Do not port `fips-exitd` to Android.** Its raw-socket design exists to
  solve a kernel boundary the phone does not have. Porting it would need root
  and would prove nothing about the unrooted case.
- Instead, add an **exit role inside the existing fips2go shim**: a second
  classifier branch for packets whose outer source is an allow-listed peer,
  forwarded through the existing protected-socket forwarder.
- One phone, one allow-listed peer, one destination serving a bounded payload
  with a known hash, **measured at the peer**.
- Test explicitly: unauthorized peer refused; screen off; app backgrounded;
  service killed; Wi-Fi→cellular handover; byte cap reached.
- Record battery with an energy measurement where available, and say so when
  only percentage is available.

Success: the peer receives the expected payload through the phone's uplink and
an unauthorized peer does not. That does not establish that a phone is a good
exit — only that it can be one.

## Open questions for fr34aky

1. Does `ExitSwitch`'s classifier already see inbound packets whose outer source
   is not a known flow, or does the reader drop those before the switch sees
   them? (This decides whether an exit branch is a filter change or a new
   reader path.)
2. Should the exit role live in the shim (userspace, unrooted) or wait for an
   upstream seam in the node?
3. Is an exit role something fips2go wants at all, or should it stay a
   separate app that embeds the node?

Question 3 decides whether this is our prototype or an upstream proposal, and
it is his call, not ours.
