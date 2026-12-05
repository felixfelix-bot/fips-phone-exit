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

## Android controls and demo packaging (this checkpoint)

- `PhoneExitConfig.kt` is the only writer of the two JSON fields. It resolves the npub
  through native `resolveNpub` (pure computation: npub → fd address) and accepts the pin
  only for a well-formed `fd00::/8` IPv6 address. Error, missing address, a non-fd
  address (e.g. a public server typed as a buyer), or a malformed stored preference
  serialises `"phone_exit_enabled": false` with a null peer — the shim stays inert.
  Fail-closed on the wire; unit-tested.
- Settings gets an "Experimental phone exit" card: buyer-npub field, "Save pin", enable
  switch. OFF by default. Controls apply on their own (not via the general Save) and
  stop a live session first, so no old pin survives until the next connect. Saving a
  pin always leaves the demo OFF and needs an explicit re-enable.
- Demo build is install-coexistent: applicationId `org.fips.android.phoneexitdemo`,
  own label, own FileProvider authority (`${applicationId}.fileprovider`). Upstream
  in-app updates are disabled in code (`Updater.DEMO_BUILD` checked before any network
  use; `MainActivity` returns before starting the check), so no upstream release APK
  can replace this build.
- Native libraries rebuilt from this tree for **all three** ABIs (arm64-v8a, armeabi-v7a,
  x86_64), keeping `build-native.sh`, `rust-toolchain.toml` and the debug `abiFilters` in
  sync as `build.yml` requires. An earlier attempt to trim the debug filter to the two
  ABIs built here failed CI's ABI-sync and APK-contents checks; the filter is restored.

## Verification

Host Rust re-run in this tree (code unchanged by this checkpoint):

- `cargo test --manifest-path shim/Cargo.toml phone_exit -- --test-threads=1`:
  **7 passed, 0 failed** (real UDP loopback echo through the protected Forwarder,
  reply encapsulation, disabled/missing/wrong peer, flow budget, idempotent shutdown,
  engine same-config rebind / revoke-by-config-rebuild / stop).
- Full host suite from the prior checkpoint: **146 passed, 1 failed, 3 ignored**;
  the existing `exit::tests::fips_carries_ipv4_in_ipv6_between_nodes` (`src/exit.rs:1395`)
  failure is untouched and unsuppressed.

Android build, this checkpoint:

- `./build-native.sh arm64-v8a x86_64` then `./build-native.sh armeabi-v7a`
  (`FIPS_NDK_HOME=~/android-sdk/ndk/26.1.10909125`): release `libfips_android.so` for
  all three ABIs. Note the script copies with `cp` into an existing jniLibs dir, so a
  re-run reports `File exists` for an already-copied ABI; the hashes below were taken
  from the APK itself, not the script's exit status.
- `./build-apk.sh` (Gradle 8.7, JDK 17, compileSdk 34): **BUILD SUCCESSFUL**.
  Final APK rebuilt with `--rerun-tasks` after all Kotlin edits (1m42s); unit tests re-ran 5/5.
- `testDebugUnitTest` — `TEST-org.fips.android.PhoneExitConfigTest.xml`:
  `tests="5" skipped="0" failures="0" errors="0"`.
- APK `android/app/build/outputs/apk/debug/app-debug.apk`, sha256
  `61b4ea3a0097ac2d740d99f8b451b829e2aa6815d3f3a06c262088f50ddd7aa0`:
  `aapt2 dump badging` → `package: name='org.fips.android.phoneexitdemo'
  versionCode='43' versionName='0.17.0-phoneexit-demo.1'`,
  `application-label:'FIPS Phone Exit Demo'`. Contains exactly three libs, one per ABI:
  `lib/arm64-v8a/libfips_android.so` (19,984,096 B), `lib/armeabi-v7a/libfips_android.so`
  (14,808,540 B), `lib/x86_64/libfips_android.so` (21,921,488 B). Page alignment read from
  the packaged libs: 0x4000 arm64/x86_64, 0x1000 armeabi-v7a. All three were rebuilt from
  this tree; the `File exists` line in the native build log is the second-ABI copy, not a
  stale library (mtime 01:11 for armeabi-v7a).
- Packaged arm64 `.so` exports 28 `Java_org_fips…` JNI symbols and carries the
  phone-exit code path (`phone_exit_enabled` string present). Packaged hash equals the
  AGP-stripped intermediate (`6d3a930d…` arm64, `da003337…` x86_64, `b0472040…` armv7);
  it differs from the jniLibs input only because AGP strips debug symbols. Rebuilt from clean outputs after the last source edit, so the
  packaged libraries are not stale artifacts.
- CI on this PR flagged the trimmed debug ABI filter (`armeabi-v7a missing from the debug
  APK`; `ABI list differs between build-native.sh and debug abiFilters`) — the filter is
  restored to three ABIs and armv7 rebuilt, not worked around in the workflow.
- Logs: `/home/c08r4d0r/.tmp/phone-exit-native-build.log`, `phone-exit-x86-build.log`,
  `phone-exit-armv7-build.log`, `phone-exit-gradle-fresh.log`, `phone-exit-gradle.log`,
  `phone-exit-android-checkpoint-tests.log`, `phone-exit-full-final.log`.

## Remaining gates

Full encrypted two-node forwarding integration is not demonstrated while the
baseline mesh test remains red. The UDP test exercises server admission/Forwarder,
not an encrypted mesh transport. No emulator/device install test, no on-device protect
verification, and no real buyer traffic through this APK yet. No payments,
discovery, keyless hotspot, public service safety, or production readiness claims.
