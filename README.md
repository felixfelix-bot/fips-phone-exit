# FIPS phone exit

Public collaboration space for investigating a phone serving authenticated FIPS mesh peers as an internet exit.

**Status: scoping; no working phone-exit prototype or hardware acceptance result is claimed.**

## Proposed scope

Reuse native FIPS/fips-exit components where possible; do not duplicate their buyer or dataplane. Investigate Android forwarding privileges, VPN/TUN ownership, upstream routing, DNS, IPv4/IPv6, battery/thermal limits, and lifecycle/background restrictions. Rooted-device experiments and stock-Android support must be labelled separately.

This is separate from transparent, keyless hotspot tethering. Peers here have authenticated mesh identities.

## Collaboration

fr34aky is invited to co-maintain this work; invitation does not imply acceptance or agreement with the proposal. Please propose scope and interface changes through issues and draft pull requests against `main`. Upstream changes require agreement from the respective upstream maintainers.

## Proposed first acceptance gate

One phone, one authenticated mesh client, a controlled upstream and a test-only mint. Record device/Android versions, privilege model, source commits and artifact hashes. Demonstrate customer traffic through the selected phone exit, settlement before paid access, entitlement/delivery cutoff, restart/replay safety and battery/lifecycle observations. Unit tests are not a substitute for this device test.

## Related work

- Native exit: https://github.com/fr34aky/fips-exit
- Phone client: https://github.com/fr34aky/fips2go
- TollGate integration draft: https://github.com/OpenTollGate/tollgate-module-basic-go/pull/1284
- Existing planning publication (not this prototype): https://github.com/felixfelix-bot/tollgate-phone-gate

No implementation or delivery date is promised until the minimal prototype is jointly scoped.
