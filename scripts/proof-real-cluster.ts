/**
 * Real-cluster proof script for virtax 0.1.23+.
 *
 * Initial real-cluster proof ran on 27 Dec 2026 (virtax 0.1.23 on a boxd
 * Frankfurt machine, native install, no nested QEMU). See README.md for the
 * recorded outcomes.
 *
 * This script executes the adopt and refuse/fix/release paths. Dead checker
 * and release rollback were proven separately on a real cluster, 27 Dec 2026.
 * Host route and EFI fork were proven separately on a real cluster,
 * 29 Dec 2026. See README.md.
 *
 * Guarded: refuses to run unless PORTA_REAL_CLUSTER=1 and VIRTAX_API are set,
 * so nobody fires it at a cluster by accident.
 *
 * Environment variables:
 *   PORTA_REAL_CLUSTER=1               Required safety guard.
 *   VIRTAX_API=...                     Cluster API URL for virtax connect().
 *   PORTA_POLICY=/path/to/policy.json  Private policy JSON (kept out of git).
 *   PORTA_POINT=pnt_...                Point ID to fork quarantined.
 *   PORTA_ADOPT_MACHINE=mch_...        Optional existing raw fork to inspect
 *                                      through the adopt path before forking.
 */
import { readFileSync } from "node:fs";
import { connect } from "virtax";
import { Porta } from "../src/controller.js";
import { SdkAdapter } from "../src/sdk-adapter.js";
import { defaultIdentityPaths, type Policy } from "../src/types.js";
import { renderVerdict } from "../src/verdict.js";

if (process.env.PORTA_REAL_CLUSTER !== "1") {
  console.log(
    "Real-cluster proof runner (proven on virtax 0.1.23, 27 to 29 Dec 2026, host route and EFI fork included).",
  );
  console.log(
    "Set PORTA_REAL_CLUSTER=1, VIRTAX_API, PORTA_POLICY=/path/to/policy.private.json, and PORTA_POINT=pnt_... to run.",
  );
  console.log("Optional: set PORTA_ADOPT_MACHINE=mch_... to run the adopt-raw-fork refusal path.");
  process.exit(0);
}

const policyPath = process.env.PORTA_POLICY;
const pointId = process.env.PORTA_POINT;
const adoptMachineId = process.env.PORTA_ADOPT_MACHINE;
if (!policyPath || !pointId) {
  throw new Error("PORTA_POLICY and PORTA_POINT are required");
}
const policy = JSON.parse(readFileSync(policyPath, "utf8")) as Policy;
policy.identity = { ...defaultIdentityPaths, ...policy.identity };
// Virtax 0.1.23 exposes no generation id path in the guest and copies boot_id.
policy.requireGenerationChange = policy.requireGenerationChange ?? false;

const client = await connect();
try {
  const adapter = new SdkAdapter(client);

  if (adoptMachineId) {
    const adoptPorta = new Porta({ adapter, policy });
    adoptPorta.adopt(adoptMachineId, pointId);
    const adoptRefused = await adoptPorta.gate();
    console.log(renderVerdict(adoptRefused));
    console.log(JSON.stringify(adoptRefused, null, 2));
  }

  const porta = new Porta({ adapter, policy });
  await porta.forkQuarantined(pointId, "porta-proof-fork");

  const refused = await porta.gate();
  console.log(renderVerdict(refused));

  const finalVerdict = await porta.gate({ fix: true, release: true });
  console.log(renderVerdict(finalVerdict));
  console.log(JSON.stringify(finalVerdict, null, 2));
} finally {
  await client.close();
}
