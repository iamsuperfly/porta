# Porta

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

No fork goes live with its parent identity, stale secrets, or open egress.

Porta is a fork safety gate for virtax points. An outside controller creates
each fork quarantined, checks it against the parent identity, the expected
secret versions, and the egress policy, refuses with named reasons when
anything is copied, stale, or open, fixes what can be fixed, rechecks the
live process, and only then opens egress and routes traffic.

## Contents

- [Overview](#overview)
- [Quick start](#quick-start)
- [How the gate works](#how-the-gate-works)
- [Attack cases](#attack-cases)
- [Verdict](#verdict)
- [Policy](#policy)
- [Virtax SDK surface](#virtax-sdk-surface)
- [Real cluster proof](#real-cluster-proof)
- [Honest limits](#honest-limits)
- [License](#license)

## Overview

A virtax point is a snapshot with memory. Forks made from one point carry
leftovers the platform does not stop at the door:

- Identity is copied. Virtax gives a fork new addresses and a new generation
  id, but does not touch `/etc/machine-id`. SSH host keys, app ids, and
  anything generated at first boot are the same in every fork of one point.
- Egress resets open. A net's egress is not taken over by a fork. The new
  machine lets everything out unless egress is given again at create.
- Secret deletion ignores points. Reported in virtax issue #2089: secrets
  and stores referenced by a point can be deleted, and a fork then starts
  reporting success with env secrets unset and secret files stale.
- Revoked secret files stay readable. Reported in issue #2090: removing
  secret files reports success while the files stay readable until cold
  stop and start.
- Guest hooks cannot block. A hook that fails or runs long holds nothing up,
  so a gate living only inside the machine is a warning, not a gate.

Porta puts the gate outside the machine, where refusal is real. Code decides.
No AI in the decision path. The refusal is the proof.

## Quick start

Judges start here. The fake control plane runs the full gate, attack cases
included, with no cluster and no setup beyond Node 22.

```sh
npm install
npm test
npm run demo
```

- `npm test` runs the attack-case suite on the fake control plane.
- `npm run demo` forks a quarantined machine, refuses it with named
  reasons, fixes it, rechecks the live process, releases it, and prints the
  verdict table plus verdict JSON.

## How the gate works

States: `QUARANTINED`, `CHECKING`, `REFUSED`, `FIXING`, `RECHECKING`,
`RELEASING`, `RELEASED`, `RELEASE_FAILED_ROLLED_BACK`,
`RELEASE_FAILED_ROLLBACK_FAILED`.

1. Quarantined fork. Own network, egress none from boot, no public port or
   host routed. Nothing reaches it, it reaches nothing.
2. Checks, split by trust boundary:
   - Controller verifies egress policy, zero public routes, secret and store
     existence plus last-set metadata, sibling fingerprint uniqueness
     against a persisted ledger, and point-to-secret dependencies.
   - Inside checker verifies machine-id, SSH host key fingerprints, app id,
     generation id, live app process start time and environment, secret
     digests, revoked file absence, and open descriptors to revoked paths.
3. Refusal. Any failure keeps egress none and no route. The verdict names
   each failed check. No secret values anywhere.
4. Fix. Lock egress down, renew identity, apply fresh secret references,
   remove revoked files, restart the app process so parent identity and old
   secrets held in copied memory die with the old process, then recheck
   everything including the live process using monotonic guest ticks.
5. Release. Real egress first, then route traffic. Any failure rolls egress
   straight back to none and records `RELEASE_FAILED_ROLLED_BACK`. If the
   rollback itself fails, Porta reports `RELEASE_FAILED_ROLLBACK_FAILED`
   honestly with `rolledBack: false` so an operator knows to inspect egress.

Secret proof is a two-step HMAC. The operator gives the controller a policy
salt and an expected digest, never the raw secret. The checker receives the
salt and a fresh run nonce over stdin, never the expected digest, and returns
a proof. The controller verifies in constant time. Verdicts record only
`digestMatch` and the version label. A replayed guest output fails on a new
nonce, and a dead or stalled checker fails closed: no attestation, no route.

Adopt-and-inspect gates an existing raw fork, for example one created with
virtax defaults where egress reset open. Porta refuses to route traffic to it
until egress is locked down and every check passes.

## Attack cases

Each case runs on the fake control plane in `npm test`:

- Copied identity: machine-id, SSH host keys, and app id equal the parent.
- Deleted secret store still referenced by a point, issue #2089 shape.
- Stale env secret: presence passes, digest refuses.
- Stale secret file after rotation.
- Revoked secret file still readable and held open, issue #2090 shape,
  including a stuck removal that must stay refused.
- Egress open by default on a raw fork, through the adopt path.
- Dead checker: no attestation, egress stays none, no route.
- Release rollback: routing fails after egress opens, egress returns to none.
- Replayed HMAC proof on a fresh nonce.
- Sibling identity collision against the persisted ledger.
- Secret rotated after point capture, flagged stale by the guard.
- Public route already attached before release.
- Verdict hygiene: no secret values, no salt, no expected digest, no raw
  SHA-256 of a secret.

## Verdict

Every run ends refused or released. The verdict lists each check, each
failure by name, the fix actions taken, and the release outcome, as a table
and as JSON. Secret checks show `digestMatch` and the version label only.
Secret values never appear.

## Policy

Policy is one JSON object: parent fingerprint, secret expectations with
version labels, revoked paths, app process facts, identity paths, and the
release egress plus route. Secret expectations carry private controller
material, the policy salt and expected digest. Together they allow offline
guessing of weak secrets, so the policy file stays out of git, out of
verdicts, and out of logs. See `src/types.ts` for the exact shape.

## Virtax SDK surface

Porta drives virtax through the TypeScript SDK, npm package `virtax`. The
adapter in `src/sdk-adapter.ts` maps Porta operations to real SDK calls:

- `network.create` for the quarantine network
- `point.get`, `image.point`, `machine.create` with `device.net` egress
  false and `{ wait: true, signal: AbortSignal.timeout(...) }` for the
  quarantined fork
- `machine.get` and `machine.setEgress` for egress policy
- `port.list`, `host.list`, `port.point`, `host.point` for routes
- `secret.get` and `secret.getStore` for secret metadata, never values,
  classifying missing resources with `failed(err, "missing")`
- `machine.setEnvironment` preserving existing plain string env vars when
  applying fresh secret references
- `machine.fs.exists`, `machine.fs.mkdir`, and `machine.fs.write` to install
  `/opt/porta/{package.json,guest.js,checker.js,hmac.js}` automatically on
  OCI forks when missing
- `machine.exec` with input on stdin for the inside checker and fixer

Gaps found in the SDK, plainly:

- No generation id in the SDK. The checker reads a guest path from policy,
  unverified until real cluster proof.
- Point objects expose no secret references, so the point-to-secret guard
  tracks dependencies itself.
- Secret `usedBy` lists machines, certificates, issuers, and registry
  credentials, not points. That is issue #2089.
- Auto-installing `/opt/porta/guest.js` via `machine.fs.write`, live egress
  mutability, and switch-traffic onto a running fork are all SDK calls,
  untested on a real cluster until proof runs.

## Real cluster proof

`scripts/proof-real-cluster.ts` is a guarded skeleton, untested until a
virtax cluster is available. It lists the exact checks to run first: copied
identity, egress none from boot, deleted store and rotated secret cases,
revoked file behaviour, live egress mutability, switch-traffic onto a
running fork, point memory resume behaviour, generation id source, checker
deployment, and the nested install path on boxd machines. Nothing in this
repo claims real-cluster results yet.

## Honest limits

- Identity reset scripts exist outside virtax. Regeneration alone is not the
  wedge. The wedge is the refusal gate tied to virtax points, secret
  references, egress, and traffic routing before a fork receives traffic.
- The fake control plane proves gate logic, not virtax behaviour. Reported
  issues #2089, #2090, and #2189 are reproduced in the fake from their
  reports and stay unproven on real virtax until cluster proof runs.
- Renewing files is not enough while the copied process holds parent
  identity and old secrets in memory. Porta requires a restart after fixing
  and proves it from the live process start time, or refuses.

## License

MIT. See [LICENSE](LICENSE).
