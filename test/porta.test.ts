import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { Porta } from "../src/controller.js";
import { FakeControlPlane } from "../src/fake.js";
import { PointSecretGuard } from "../src/guard.js";
import { expectedDigest, freshNonce, freshSalt, proofFor, verifyProof } from "../src/hmac.js";
import { Ledger } from "../src/ledger.js";
import { renderReceipt } from "../src/receipt.js";
import { Gate } from "../src/state.js";
import { defaultIdentityPaths, type Policy } from "../src/types.js";

const sha = (v: string) => createHash("sha256").update(v).digest("hex");

function setup(overrides: Partial<Policy> = {}) {
  const fake = new FakeControlPlane();
  const salt = freshSalt();
  fake.seedStore("sto_main", { API_KEY: "fresh-value", TOKEN_FILE: "fresh-file-value" });
  fake.seedParent({
    processEnv: { API_KEY: "fresh-value" },
    secretFiles: { "/run/secrets/token": "fresh-file-value" },
  });
  const policy: Policy = {
    parent: {
      machineIdHash: sha("parent-machine-id"),
      sshHostKeyFingerprints: ["SHA256:parenthostkey"],
      appIdHash: sha("parent-app-id"),
    },
    parentGenerationId: "gen-parent",
    requireGenerationChange: true,
    secrets: [
      {
        name: "API_KEY",
        storeId: "sto_main",
        kind: "env",
        version: "v2",
        policySalt: salt,
        expectedDigest: expectedDigest(salt, "fresh-value"),
      },
      {
        name: "TOKEN_FILE",
        storeId: "sto_main",
        kind: "file",
        path: "/run/secrets/token",
        version: "v2",
        policySalt: salt,
        expectedDigest: expectedDigest(salt, "fresh-file-value"),
      },
    ],
    revokedPaths: ["/run/secrets/old-token"],
    app: { appIdPath: "/var/lib/app/id", processMatch: "app", restartCommand: "restart-app" },
    identity: defaultIdentityPaths,
    release: {
      egress: [{ action: "allow", to: "203.0.113.0/24", protocol: "tcp", ports: [443] }],
      route: { type: "port", id: "prt_main", net: "main", port: 8080 },
    },
    ...overrides,
  };
  return { fake, policy, salt };
}

test("state machine refuses illegal transitions", () => {
  const gate = new Gate();
  assert.throws(() => gate.move("RELEASED"), /illegal transition/);
  gate.move("CHECKING");
  gate.move("REFUSED");
  gate.move("FIXING");
  gate.move("RECHECKING");
  gate.move("RELEASING");
  gate.move("RELEASE_FAILED_ROLLED_BACK");
  assert.equal(gate.state, "RELEASE_FAILED_ROLLED_BACK");
});

test("attack: copied identity refuses, fix renews and releases", async () => {
  const { fake, policy } = setup();
  const porta = new Porta({ adapter: fake, policy });
  await porta.forkQuarantined("pnt_parent1", "fork-a");
  const refused = await porta.gate();
  assert.equal(refused.state, "REFUSED");
  assert.ok(refused.refusalReasons.includes("IDENTITY_COLLISION_MACHINE_ID"));
  assert.ok(refused.refusalReasons.includes("SSH_HOST_KEY_COLLISION"));
  assert.ok(refused.refusalReasons.includes("APP_ID_COLLISION"));
  const machine = await fake.getMachine(refused.machineId);
  assert.equal(machine.nets[0]!.egress, "none");
  assert.equal((await fake.listRoutes(refused.machineId)).length, 0);

  const released = await porta.gate({ fix: true, release: true });
  assert.equal(released.state, "RELEASED");
  assert.equal(released.release.routed, true);
  assert.equal((await fake.listRoutes(released.machineId)).length, 1);
});

test("attack: deleted secret store refuses before promotion, guard names it", async () => {
  const { fake, policy } = setup();
  const guard = new PointSecretGuard();
  const meta = await fake.secretMeta("sto_main", "API_KEY");
  guard.register("pnt_parent1", [
    { storeId: "sto_main", name: "API_KEY", version: "v2", lastSetAtCapture: meta.lastSet },
  ]);
  fake.deleteStore("sto_main");
  const porta = new Porta({ adapter: fake, policy, guard });
  await porta.forkQuarantined("pnt_parent1", "fork-b");
  const receipt = await porta.gate({ fix: true, release: true });
  assert.equal(receipt.state, "REFUSED");
  assert.ok(receipt.refusalReasons.includes("SECRET_STORE_MISSING"));
  assert.ok(receipt.refusalReasons.includes("POINT_SECRET_BROKEN"));
  assert.equal((await fake.listRoutes(receipt.machineId)).length, 0);
});

test("attack: stale env secret fails digest, presence alone never passes", async () => {
  const { fake, policy } = setup();
  fake.guest("mch_parent1").processEnv.API_KEY = "stale-value";
  const porta = new Porta({ adapter: fake, policy });
  await porta.forkQuarantined("pnt_parent1", "fork-c");
  const receipt = await porta.gate();
  assert.ok(receipt.refusalReasons.includes("ENV_SECRET_DIGEST_MISMATCH"));
  const check = receipt.checks.find((c) => c.id === "secret-digest:API_KEY")!;
  assert.equal(check.digestMatch, false);
  assert.equal(check.version, "v2");
});

test("attack: stale secret file fails digest", async () => {
  const { fake, policy } = setup();
  fake.guest("mch_parent1").secretFiles["/run/secrets/token"] = "old-file-value";
  const porta = new Porta({ adapter: fake, policy });
  await porta.forkQuarantined("pnt_parent1", "fork-d");
  const receipt = await porta.gate();
  assert.ok(receipt.refusalReasons.includes("SECRET_FILE_DIGEST_MISMATCH"));
});

test("attack: revoked file readable refuses, stuck removal stays refused", async () => {
  const { fake, policy } = setup();
  fake.guest("mch_parent1").revokedPresent = ["/run/secrets/old-token"];
  fake.guest("mch_parent1").openRevoked = [{ pid: 100, path: "/run/secrets/old-token" }];
  const porta = new Porta({ adapter: fake, policy });
  const machine = await porta.forkQuarantined("pnt_parent1", "fork-e");
  fake.stickRevoked(machine.id);
  const receipt = await porta.gate({ fix: true, release: true });
  assert.equal(receipt.state, "REFUSED");
  assert.ok(receipt.refusalReasons.includes("REVOKED_FILE_PRESENT"));
  assert.equal((await fake.listRoutes(machine.id)).length, 0);
});

test("attack: egress open by default on raw fork, adopt path refuses then locks down", async () => {
  const { fake, policy } = setup();
  const raw = fake.rawFork("pnt_parent1", "raw-fork");
  assert.equal(raw.nets[0]!.egress, "all");
  const porta = new Porta({ adapter: fake, policy });
  porta.adopt(raw.id, "pnt_parent1");
  const refused = await porta.gate();
  assert.equal(refused.state, "REFUSED");
  assert.ok(refused.refusalReasons.includes("EGRESS_NOT_NONE"));
  assert.equal(refused.adopted, true);

  const released = await porta.gate({ fix: true, release: true });
  assert.equal(released.state, "RELEASED");
  assert.ok(released.fixes.some((f) => f.includes("locked egress to none")));
});

test("attack: dead checker fails closed, no attestation no route", async () => {
  const { fake, policy } = setup();
  const porta = new Porta({ adapter: fake, policy });
  const machine = await porta.forkQuarantined("pnt_parent1", "fork-f");
  fake.killChecker(machine.id);
  const receipt = await porta.gate({ fix: true, release: true });
  assert.equal(receipt.state, "REFUSED");
  assert.ok(receipt.refusalReasons.includes("CHECKER_NO_ATTESTATION"));
  const view = await fake.getMachine(machine.id);
  assert.equal(view.nets[0]!.egress, "none");
  assert.equal((await fake.listRoutes(machine.id)).length, 0);
});

test("attack: release route failure rolls egress back to none", async () => {
  const { fake, policy } = setup();
  const porta = new Porta({ adapter: fake, policy });
  const machine = await porta.forkQuarantined("pnt_parent1", "fork-g");
  fake.failRoutes(machine.id);
  const receipt = await porta.gate({ fix: true, release: true });
  assert.equal(receipt.state, "RELEASE_FAILED_ROLLED_BACK");
  assert.equal(receipt.release.egressApplied, true);
  assert.equal(receipt.release.rolledBack, true);
  const view = await fake.getMachine(machine.id);
  assert.equal(view.nets[0]!.egress, "none");
});

test("attack: replayed HMAC proof fails on a fresh nonce", () => {
  const salt = freshSalt();
  const digest = expectedDigest(salt, "fresh-value");
  const nonceA = freshNonce();
  const proof = proofFor(salt, nonceA, "fresh-value");
  assert.equal(verifyProof(nonceA, digest, proof), true);
  assert.equal(verifyProof(freshNonce(), digest, proof), false);
  assert.equal(verifyProof(nonceA, digest, proofFor(salt, nonceA, "stale-value")), false);
  assert.equal(verifyProof(nonceA, digest, null), false);
});

test("sibling collision refuses against the ledger, ledger persists to disk", async () => {
  const dir = mkdtempSync(join(tmpdir(), "porta-ledger-"));
  const path = join(dir, "ledger.json");
  const { fake, policy } = setup();
  const ledger = new Ledger(path);
  const first = new Porta({ adapter: fake, policy, ledger });
  await first.forkQuarantined("pnt_parent1", "fork-h1");
  const released = await first.gate({ fix: true, release: true });
  assert.equal(released.state, "RELEASED");

  // Second fork whose guest identity was renewed to the same values as the first.
  const second = new Porta({ adapter: fake, policy, ledger: new Ledger(path) });
  const machine2 = await second.forkQuarantined("pnt_parent1", "fork-h2");
  const guest1 = fake.guest(released.machineId);
  const guest2 = fake.guest(machine2.id);
  guest2.machineId = guest1.machineId;
  guest2.sshHostKeyFingerprints = [...guest1.sshHostKeyFingerprints];
  guest2.appId = guest1.appId;
  const receipt = await second.gate();
  assert.ok(receipt.refusalReasons.includes("SIBLING_IDENTITY_COLLISION"));
  const saved = JSON.parse(readFileSync(path, "utf8")) as { entries: unknown[] };
  assert.ok(saved.entries.length >= 2);
});

test("guard flags secret rotated after point capture as stale", async () => {
  const { fake, policy } = setup();
  const guard = new PointSecretGuard();
  const meta = await fake.secretMeta("sto_main", "API_KEY");
  guard.register("pnt_parent1", [
    { storeId: "sto_main", name: "API_KEY", version: "v1", lastSetAtCapture: meta.lastSet },
  ]);
  fake.rotateSecret("sto_main", "API_KEY", "rotated-value");
  const porta = new Porta({ adapter: fake, policy, guard });
  await porta.forkQuarantined("pnt_parent1", "fork-i");
  const receipt = await porta.gate();
  assert.ok(receipt.refusalReasons.includes("POINT_SECRET_STALE"));
});

test("receipt carries no secret material, no salt, no expected digest", async () => {
  const { fake, policy, salt } = setup();
  fake.guest("mch_parent1").processEnv.API_KEY = "stale-value";
  const porta = new Porta({ adapter: fake, policy });
  await porta.forkQuarantined("pnt_parent1", "fork-j");
  const receipt = await porta.gate({ fix: true, release: true });
  const text = JSON.stringify(receipt) + renderReceipt(receipt);
  assert.ok(!text.includes("fresh-value"));
  assert.ok(!text.includes("stale-value"));
  assert.ok(!text.includes(salt));
  assert.ok(!text.includes(policy.secrets[0]!.expectedDigest));
  assert.ok(!text.includes(sha("fresh-value")));
  assert.ok(text.includes("digestMatch=true"));
});

test("public route already attached refuses", async () => {
  const { fake, policy } = setup();
  const porta = new Porta({ adapter: fake, policy });
  const machine = await porta.forkQuarantined("pnt_parent1", "fork-k");
  await fake.route({ type: "port", id: "prt_early", net: "main", port: 8080 }, machine.id);
  const receipt = await porta.gate();
  assert.ok(receipt.refusalReasons.includes("PUBLIC_ROUTE_ATTACHED"));
});
