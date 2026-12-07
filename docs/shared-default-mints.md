# Proposed shared default mint list

A router and an exit that accept different issuers cannot settle a first token. The
roadmap asks for substantial overlap; the inventory found zero, not from disagreement
but because **fips-exit ships no defaults at all**. Its docs require the operator to set
`MINTS`. TollGate ships seven.

This publishes a proposed common default rather than waiting on either project to change
its own list:

```
https://mint.coinos.io
```

## Why this one

- It is already first in TollGate's shipped defaults, so adopting it creates a non-empty
  intersection **without asking TollGate to change anything**.
- fips-exit ships nothing, so it can adopt the list wholesale with no conflict.
- One entry is the point. A longer list would be the union of two projects' preferences
  and would ask every operator to trust issuers they never chose. One common mint is enough
  for a payment to be possible, which is the objective.

## What adoption means

The shared rule, verbatim from the Go package:

> accepted as payment for access by default; the operator may replace the list

This is a proposal, not an agreement. It does **not** claim either project has accepted it,
nor that a shared URL settles terms, fees, unit or issuer trust. It does not claim that
this mint is safer or better than another; it is chosen to remove an avoidable mismatch.

An operator of fips-exit would configure:

```sh
MINTS=https://mint.coinos.io
```

An operator of TollGate need not change anything to get the intersection — this mint is
already in its shipped defaults. An operator who has overridden those defaults would
include it in the accepted-mints configuration, or choose another mint and deliberately
align both ends themselves.

## The code and the fence

The canonical proposal lives in `src/mintoverlap/shared_defaults.go` in
[tollgate-module-basic-go PR #1284](https://github.com/OpenTollGate/tollgate-module-basic-go/pull/1284).
`SharedDefaults()` returns the list, `SharedRule()` states the acceptance rule, and
`shared_defaults_test.go` pins its properties:

- well-formed and normalised (a string comparison between two implementations agrees
  with semantic comparison),
- no duplicates,
- intersects TollGate's real shipped defaults,
- substantial at a 0.5 threshold against the smaller list,
- a complete match when adopted wholesale by a project that ships no defaults,
- short (at most four entries, by policy).

The intersection test was verified to fail when the entry was replaced with a non-TollGate
mint, so it is a working fence, not decoration. Membership may change; those properties
may not.

## What has not happened yet

- No upstream fips-exit code or defaults have been changed.
- No mint has been health-checked or financially audited as part of this proposal.
- No operator has been asked to change their trust policy.
- No payment is claimed to work merely because the same URL is configured on both ends.
  The exit still has to redeem at the mint before access is given, and the bench gate
  still has to settle a first token end to end.
