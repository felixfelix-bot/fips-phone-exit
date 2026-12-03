# Phone exit progress

Rust checkpoint: config + authenticated receive bridge + protected server Forwarder
wired; replies route only to mesh. Stop and config revocation covered, unchanged
TUN rebind preserves state. Bounded ingress/output and conservative flow budget.

Host targeted 7/7; full 146 passed / 1 existing ACL failure / 3 ignored.
See REPORT.md for exact limitations and evidence. Next: resolve baseline encrypted
mesh test, add full bridge round-trip proof, then Kotlin configuration/UI and Android
ABI/APK/device validation. No upstream or infrastructure writes.
