# Experimental phone exit — seam checkpoint, not a working Android demo

## Implemented

Imported fips2go at 05fe475, preserving its MIT license/notices and merging the existing own-repository history (README and feasibility document preserved). No upstream writes.

`shim/src/phone_exit.rs` provides a separate userspace Forwarder instance with an explicit enabled flag, a single pinned fd00::/8 peer, outer source/destination validation, derived inner IPv4 source validation, bounded ingress queue, TCP MSS clamp, reply wrapping, and stop/revoke lifecycle. Missing/invalid peer or disabled state starts no forwarder. IPv4 TCP/UDP only; fragments and oversized packets are refused. Callers MUST supply authenticated mesh-delivered packets, not untrusted underlay packets.

## Real verification

- Tests written against inert seam first: 2 failed (admission and reply), 2 passed (refusals). This is not a claim that every refusal had independent RED evidence.
- Implemented seam: all 4 tests pass, including wrong peer/source/destination/fragments, disabled/empty allowlist, admission + stop, reply shape/destination.
- Full host suite: 143 passed, 1 failed, 3 ignored. The failing existing `exit::tests::fips_carries_ipv4_in_ipv6_between_nodes` also fails when the new module is removed (baseline); packet did not arrive at node B. Suite logs include peer ACL denial.
- Host compilation succeeded with pinned Rust 1.94.1 and libclang18.
- No Android JNI build/APK produced, no emulator boot, no UI/device verification.
- Reply test injects the output channel; it does NOT prove internet round-trip forwarding.

## Required next checkpoint

Wire server admission before the buyer-side ExitSwitch drop path in the authenticated mesh receive bridge. Route replies through mesh output, never the phone TUN. Own lifecycle under engine shutdown/rebind, leaving VpnService the dataplane owner and passing its protect callback. Add default-off config and visible experimental toggle + pinned-peer field. Build arm64 and x86_64 JNI then APK, run host UDP loopback end-to-end forwarding test and isolated emulator test. Review resource bounds: existing Forwarder output channel remains unbounded; this checkpoint is not safe for untrusted/public service deployment. No payment, discovery, keyless hotspot, or production claims.

Worker delegation failed before edits (output truncation), so this is deliberately the authorized seam-only checkpoint. Existing native build observed in a different repository was not touched or claimed as this build.
