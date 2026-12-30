# Porta

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

No fork goes live with its parent identity, stale secrets, or open egress.

Porta is a fork safety gate for virtax points. An outside controller creates
each fork quarantined, checks it against the parent identity, the expected
secret versions, and the egress policy, refuses with named reasons when
anything is copied, stale, or open, fixes what can be fixed, rechecks the
live process, and only then opens egress and routes traffic.

## Judges start here

| Try this | What happens | Proof |
|---|---|---|
| Watch the demo | Refused, fixed, rechecked, released | https://youtu.be/HJCUQktskv4 |
| Run the test suite | Attack cases, no cluster needed | 34 tests pass |
| Run the demo | Refuses first, then releases | Verdict table and JSON |

## Contents

- [Judges start here](#judges-start-here)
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

- Identity is copied. Virtax gives a fork new addresses, but does not touch
  `/etc/machine-id`. SSH host keys, app ids, boot id, and anything generated
  at first boot are the same in every fork of one point. Proven on virtax
  0.1.23, 27 Dec 2026.
- Egress resets open. A net's egress is not taken over by a fork. The new
  machine lets everything out unless egress is given again at create.
  Proven on 0.1.23: a raw fork came up with egress open.
- Stale secrets ride in copied memory. Rotate a secret after point capture
  and the fork process still carries the old env value until restart.
  Proven on 0.1.23: point at v1, store rotated to v3, fork process env
  still v1. Secret files in a point are held by every fork of that point.
- Guest hooks cannot block. A hook that fails or runs long holds nothing up,
  so a gate living only inside the machine is a warning, not a gate.

Porta puts the gate outside the machine, where refusal is real. Code decides.
No AI in the decision path. The refusal is the proof.

All code in this repository was built from scratch in December 2026, with no
earlier codebase.

## Quick start

The fake control plane runs the full gate, attack cases included, with no
cluster and no setup beyond Node 22.

```sh
git clone https://github.com/iamsuperfly/porta.git
cd porta
npm install
npm test
npm run demo
```

- `npm test` runs the attack-case suite on the fake control plane.
  Expected: 34 tests pass, 0 fail.
- `npm run demo` forks a quarantined machine, refuses it with named
  reasons, fixes it, rechecks the live process, releases it, and prints the
  verdict table plus verdict JSON. Expected: first verdict REFUSED, then
  RELEASED.
- Fake demo counts differ from real cluster counts because the real cluster
  policy checked more targets while keeping the generation check off. The
  fake demo shows REFUSED at 7 pass 5 fail, then RELEASED at 13 pass. The
  real cluster run passed 14 checks, listed under Real cluster proof.
- The demo generation check pass is fake only. On real virtax 0.1.23 the
  generation check stays off, as listed under Virtax SDK surface.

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
virtax defaults where egress reset open. It records `EGRESS_NOT_NONE`, locks
egress down to none immediately during check and refusal, and refuses to
route traffic until every check passes.

## Attack cases

Each case runs on the fake control plane in `npm test`:

- Copied identity: machine-id, SSH host keys, and app id equal the parent.
- Deleted secret store still referenced by a point. Fake case from reported
  issue #2089, fixed on virtax 0.1.23 as tested.
- Stale env secret: presence passes, digest refuses.
- Stale secret file after rotation.
- Revoked secret file still readable and held open, including a stuck
  removal that must stay refused. Fake case from reported issue #2090, not
  reproduced on virtax 0.1.23.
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
- `machine.exec` with input on stdin for the inside checker and fixer on
  OCI forks. EFI forks run nothing of virtax inside, so the adapter takes
  an `ssh` option and runs the same checker and fixer over SSH, writing
  fresh secret files from operator supplied values.

Gaps found in the SDK, plainly:

- No generation id in the SDK and no guest path found on 0.1.23. Boot id is
  copied by forks, so generation change checks stay off.
- Point objects expose no secret references, so the point-to-secret guard
  tracks dependencies itself.
- Secret `usedBy` included the point on 0.1.23 and store deletion was
  refused while in use. Reported issue #2089 is fixed as tested.
- Guest install, live egress mutability, and port and host switch-traffic
  onto a running fork were proven on a real cluster, 27 to 29 Dec 2026.

## Real cluster proof

Proven on virtax 0.1.23 on a boxd Frankfurt machine, 27 to 29 Dec 2026,
native install, no nested QEMU:

- Porta gate run RELEASED, 14 checks pass. Adopt raw fork REFUSED, 5 named
  reasons: egress open, machine-id collision, SSH host key collision, app
  id collision, env secret digest mismatch.
- Quarantined fork egress none from boot, fetch fails. Live egress open,
  fetch 200, no restart. Back to none, fetch fails.
- Point memory resumes, counter continues. Reported issue #2189 not
  reproduced. Revoked secret file removal worked. Reported issue #2090 not
  reproduced. Secret store deletion refused while a point used it.
  Reported issue #2089 fixed as tested.
- External curl through the routed port reached the released fork.
- Host route, 29 Dec 2026: host gate.porta.test in a cluster zone routed
  to the parent, curl gate-app 200. Raw fork adopt REFUSED, 8 pass 5 fail,
  egress locked none, host stayed on the parent, curl gate-app 200. Fix and
  release RELEASED, 14 pass 0 fail, host switched to the fork, curl
  gate-app 200. Invalid host id release failed and rolled back, egress
  verified none, no route on the fork.
- Host public DNS name, 30 Dec 2026: host
  gate.109.94.96.223.sslip.io, a public DNS name resolving to the boxd
  proxy address, reached the ingress through a raw TCP forward to port
  443. Curl gate-app 200 on the parent, raw fork adopt REFUSED, 8 pass
  5 fail, host stayed on the parent, curl gate-app 200. Fix and release
  RELEASED, 14 pass 0 fail, host switched to the fork, curl gate-app
  200. Invalid host id release rolled back, egress none.
- EFI fork, 29 Dec 2026: Debian cloud image booted through UEFI, point
  captured, secret rotated. Raw fork copied machine-id, SSH host key, and
  app id, carried the stale secret file, egress open, fetch 200. Porta
  adopt over SSH REFUSED, 6 pass 5 fail, egress locked none, outbound
  fetch failed. Fix over SSH renewed identity, wrote the fresh secret
  file, restarted the app. RELEASED, 12 pass 0 fail, egress all, traffic
  routed, external curl gate-app 200.
- Dead checker fails closed: guest script missing, verdict REFUSED with
  CHECKER_NO_ATTESTATION, egress stayed none, no route added.
- Release rollback: route failed after egress opened, verdict
  RELEASE_FAILED_ROLLED_BACK, egress verified back to none live.
- Proof runner: `scripts/proof-real-cluster.ts` (run with
  `npm run build && node dist/scripts/proof-real-cluster.js`, guarded behind
  `PORTA_REAL_CLUSTER=1`). It covers the adopt and refuse/fix/release paths;
  the dead-checker, release-rollback, host-route, and EFI proofs were run
  separately on the cluster.

## Honest limits

- Identity reset scripts exist outside virtax. Regeneration alone is not
  enough. Porta is the refusal gate tied to virtax points, secret
  references, egress, and traffic routing before a fork receives traffic.
- The fake control plane proves gate logic. Real cluster proof covers the
  cases listed above on virtax 0.1.23, host route and EFI fork included.
- EFI forks need SSH access and Node inside for the checker, and fresh
  secret files come from operator supplied values over SSH, because the
  virtax API never returns secret values and nothing of virtax runs inside
  an EFI machine. The host public DNS proof used an sslip.io name
  resolving to the boxd proxy address and a raw TCP forward to ingress
  port 443, because the cluster host range address is private behind
  boxd NAT. Virtax reported the host resolves and ready as false, since
  the name does not resolve to the host range address. A delegated zone
  or a host name on standard port 443 still needs a public address the
  operator controls.
- Renewing files is not enough while the copied process holds parent
  identity and old secrets in memory. Porta requires a restart after fixing
  and proves it from the live process start time, or refuses.

## License

MIT. See [LICENSE](LICENSE).
