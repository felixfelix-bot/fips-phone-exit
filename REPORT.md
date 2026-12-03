# Experimental phone exit — Rust integration checkpoint

## Implemented

Imported fips2go at 05fe475 with its MIT notices intact; own repository only.
Default-off JSON fields: `phone_exit_enabled` and `phone_exit_peer` (the buyer's
fd00::/8 mesh IPv6 address). Missing/invalid-range/self peer leaves the server inert;
malformed address syntax rejects config parsing. No Kotlin changes yet.

The pump's receive bridge admits the pinned peer before buyer `ExitSwitch` handling.
It consumes only `Node::enable_app_owned_tun()` delivery. In pinned FIPS 8b8433a,
`src/node/handlers/session.rs` authenticates/decrypts the session message, then
lines 678–694 reconstruct source IPv6 from that session's NodeAddr and destination
from the local identity before sending to this channel. No raw underlay metadata
or caller-supplied authentication flag is used. Replies use the node outbound
channel, never the phone TUN writer. Default-disabled mode keeps blocking receive.

The separate Forwarder receives the existing VpnService socket-protect callback.
Bridge ownership stops/joins it on shutdown and failed startup. Same-config TUN
rebind keeps it; changing enabled/pinned-peer config rebuilds the node and revokes
old state. Queues are 64 packets each, reply burst is 64, mesh output is nonblocking,
and admission has a conservative 64-distinct-flow lifetime budget (restart resets
it). This is not a full ipstack memory/CPU bound or production abuse defense.

## Verification

- `cargo test --manifest-path shim/Cargo.toml phone_exit -- --test-threads=1`:
  **7 passed**, including a real UDP loopback echo through the protected Forwarder,
  reply encapsulation, disabled/missing/wrong peer, flow budget, idempotent shutdown,
  and engine same-config rebind / revoke-by-config-rebuild / stop.
- UDP test observes a valid socket fd in the protect callback before the receiver
  gets payload. It uses actual UDP echo replies, not the injected output-channel
  fixture (which remains a separate validation test).
- Full host suite: **146 passed, 1 failed, 3 ignored**. Existing baseline failure:
  `exit::tests::fips_carries_ipv4_in_ipv6_between_nodes`, `src/exit.rs:1395:9`,
  `IPv4-in-IPv6 packet did not arrive intact at node B`; logs report
  `Rejected peer by ACL ... context=outbound_connect decision=denylist match`.
  Prior checkpoint reproduced this with the seam removed. Not fixed or suppressed.
- Host builds source `android-env.sh` with `FIPS_LIBCLANG_PATH=/usr/lib/llvm-18/lib`.
  Script warns default NDK path is missing; host compilation/tests succeed.
- Logs: manager scratch `phone-exit-targeted.log` and `phone-exit-full.log`.

## Remaining gates

Full encrypted two-node forwarding integration is not demonstrated while the
baseline mesh test remains red. The UDP test exercises server admission/Forwarder,
not an encrypted mesh transport. No Android ABI build, APK, UI toggle/pin field,
emulator/device test, or on-device protect verification yet. No payments,
discovery, keyless hotspot, public service safety, or production readiness claims.
