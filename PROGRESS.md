# Phone exit progress

Rust checkpoint: config + authenticated receive bridge + protected server Forwarder
wired; replies route only to mesh. Stop and config revocation covered, unchanged
TUN rebind preserves state. Bounded ingress/output and conservative flow budget.

Host targeted 7/7; full 146 passed / 1 existing ACL failure / 3 ignored.
See REPORT.md for exact limitations and evidence. Android controls added (fail-closed
pin validation, default-off, lifecycle stop on change), demo-unique applicationId with
upstream updater disabled, arm64-v8a + x86_64 native libs rebuilt, APK built
(versionCode 43, sha256 709601ec…), Gradle unit tests 5/5. Next: emulator/device install
and on-device protect verification, full bridge round-trip proof, resolve baseline
encrypted mesh test. No upstream or infrastructure writes.
