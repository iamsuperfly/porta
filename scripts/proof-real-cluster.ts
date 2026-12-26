/**
 * Real-cluster proof script. UNTESTED until a virtax cluster is available.
 * Nothing here has run against real virtax yet. Do not claim otherwise.
 *
 * Guarded: refuses to run unless PORTA_REAL_CLUSTER=1 and VIRTAX_API is set,
 * so nobody fires it at a cluster by accident.
 *
 * Exact checks to run, in order, recording pass or fail with evidence:
 * 1. Fork copies machine-id and SSH host keys from the point.
 * 2. Egress none at create holds from boot, before any guest code runs.
 * 3. Deleted secret store case reproduces, issue #2089 shape: delete a store
 *    a point references, fork, observe env unset and secret file stale while
 *    machine start reports success.
 * 4. Rotated secret case: rotate after capture, fork carries the older value.
 * 5. Revoked secret file case reproduces if safely testable, issue #2090:
 *    remove secret files through machine env, check files stay readable,
 *    check whether in-guest removal works or cold stop and start is required.
 * 6. Egress mutability live: setEgress none to rules on a running fork,
 *    no restart, confirm from outside the guest.
 * 7. Switch-traffic onto a running fork: port.point and host.point move
 *    traffic only after Porta release, curl fails before, answers after.
 * 8. Point memory resume behaviour on the actual cluster and release,
 *    issue #2189 shape: counter process captured in a point, fork, does the
 *    count continue or restart. Shape the demo on what is true.
 * 9. Generation id source inside the guest: find the real path or API, the
 *    SDK exposes none today. Update policy identity.generationIdPath.
 * 10. Guest checker deployment: install dist/src/guest.js at
 *     /opt/porta/guest.js in the guest image, confirm exec stdin delivery
 *     and timeout behaviour when the checker stalls.
 * 11. setEnvironment effect on a running app: fresh secret refs plus app
 *     restart, confirm the live process environment carries fresh values.
 * 12. Nested install path when the server is a boxd machine, issue #2049:
 *     virtax inside a nested Ubuntu QEMU/KVM machine when the boxd kernel
 *     lacks the host module config.
 */
import { connect } from "virtax";
import { Porta } from "../src/controller.js";
import { SdkAdapter } from "../src/sdk-adapter.js";
import { renderVerdict } from "../src/verdict.js";
import { defaultIdentityPaths, type Policy } from "../src/types.js";
import { readFileSync } from "node:fs";

if (process.env.PORTA_REAL_CLUSTER !== "1") {
  console.log("UNTESTED skeleton. Set PORTA_REAL_CLUSTER=1 and VIRTAX_API to run against a real cluster.");
  console.log("Policy file: PORTA_POLICY=/path/to/policy.private.json, point: PORTA_POINT=pnt_...");
  process.exit(0);
}

const policyPath = process.env.PORTA_POLICY;
const pointId = process.env.PORTA_POINT;
if (!policyPath || !pointId) {
  throw new Error("PORTA_POLICY and PORTA_POINT are required");
}
const policy = JSON.parse(readFileSync(policyPath, "utf8")) as Policy;
policy.identity = { ...defaultIdentityPaths, ...policy.identity };

const client = await connect();
try {
  const porta = new Porta({ adapter: new SdkAdapter(client), policy });
  await porta.forkQuarantined(pointId, "porta-proof-fork");
  const verdict = await porta.gate({ fix: true, release: true });
  console.log(renderVerdict(verdict));
  console.log(JSON.stringify(verdict, null, 2));
} finally {
  await client.close();
}
