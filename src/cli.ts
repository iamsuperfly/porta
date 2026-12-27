import { createHash } from "node:crypto";
import { Porta } from "./controller.js";
import { FakeControlPlane } from "./fake.js";
import { expectedDigest, freshSalt } from "./hmac.js";
import { renderVerdict } from "./verdict.js";
import { defaultIdentityPaths, type Policy } from "./types.js";

/**
 * Judge demo on the fake control plane, no cluster needed:
 * a fork copies parent identity and a stale env secret, Porta refuses with
 * named reasons, fixes, rechecks the live process, then releases.
 * Demo values are invented for the fake only, no real secret anywhere.
 */
async function demo(): Promise<void> {
  const fake = new FakeControlPlane();
  const salt = freshSalt();
  fake.seedStore("sto_demo", { API_KEY: "demo-fresh-value" });
  fake.seedParent({
    processEnv: { API_KEY: "demo-stale-value" },
    revokedPresent: ["/run/secrets/old-token"],
  });
  const policy: Policy = {
    parent: {
      machineIdHash: createHash("sha256").update("parent-machine-id").digest("hex"),
      sshHostKeyFingerprints: ["SHA256:parenthostkey"],
      appIdHash: createHash("sha256").update("parent-app-id").digest("hex"),
    },
    parentGenerationId: "gen-parent",
    // Fake demo exercises generation change; real virtax 0.1.23 has no guest generation id path, so set false there.
    requireGenerationChange: true,
    secrets: [
      {
        name: "API_KEY",
        storeId: "sto_demo",
        kind: "env",
        version: "v2",
        policySalt: salt,
        expectedDigest: expectedDigest(salt, "demo-fresh-value"),
      },
    ],
    revokedPaths: ["/run/secrets/old-token"],
    app: { appIdPath: "/var/lib/app/id", processMatch: "app", restartCommand: "restart-app" },
    identity: defaultIdentityPaths,
    release: {
      egress: [{ action: "allow", to: "203.0.113.0/24", protocol: "tcp", ports: [443] }],
      route: { type: "port", id: "prt_demo", net: "main", port: 8080 },
    },
  };
  const porta = new Porta({ adapter: fake, policy });
  await porta.forkQuarantined("pnt_parent1", "demo-fork");

  const refused = await porta.gate();
  console.log(renderVerdict(refused));

  const released = await porta.gate({ fix: true, release: true });
  console.log(renderVerdict(released));
  console.log(JSON.stringify(released, null, 2));
}

if (process.argv[2] === "demo") {
  await demo();
} else {
  console.log("Usage: porta demo   (fake control plane, no cluster needed)");
}
