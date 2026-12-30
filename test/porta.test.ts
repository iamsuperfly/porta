import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { Porta } from "../src/controller.js";
import { FakeControlPlane } from "../src/fake.js";
import { PointSecretGuard } from "../src/guard.js";
import { expectedDigest, freshNonce, freshSalt, proofFor, verifyProof } from "../src/hmac.js";
import { Ledger } from "../src/ledger.js";
import { renderVerdict } from "../src/verdict.js";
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
  const verdict = await porta.gate({ fix: true, release: true });
  assert.equal(verdict.state, "REFUSED");
  assert.ok(verdict.refusalReasons.includes("SECRET_STORE_MISSING"));
  assert.ok(verdict.refusalReasons.includes("POINT_SECRET_BROKEN"));
  assert.equal((await fake.listRoutes(verdict.machineId)).length, 0);
});

test("attack: stale env secret fails digest, presence alone never passes", async () => {
  const { fake, policy } = setup();
  fake.guest("mch_parent1").processEnv.API_KEY = "stale-value";
  const porta = new Porta({ adapter: fake, policy });
  await porta.forkQuarantined("pnt_parent1", "fork-c");
  const verdict = await porta.gate();
  assert.ok(verdict.refusalReasons.includes("ENV_SECRET_DIGEST_MISMATCH"));
  const check = verdict.checks.find((c) => c.id === "secret-digest:API_KEY")!;
  assert.equal(check.digestMatch, false);
  assert.equal(check.version, "v2");
});

test("attack: stale secret file fails digest", async () => {
  const { fake, policy } = setup();
  fake.guest("mch_parent1").secretFiles["/run/secrets/token"] = "old-file-value";
  const porta = new Porta({ adapter: fake, policy });
  await porta.forkQuarantined("pnt_parent1", "fork-d");
  const verdict = await porta.gate();
  assert.ok(verdict.refusalReasons.includes("SECRET_FILE_DIGEST_MISMATCH"));
});

test("attack: revoked file readable refuses, stuck removal stays refused", async () => {
  const { fake, policy } = setup();
  fake.guest("mch_parent1").revokedPresent = ["/run/secrets/old-token"];
  fake.guest("mch_parent1").openRevoked = [{ pid: 100, path: "/run/secrets/old-token" }];
  const porta = new Porta({ adapter: fake, policy });
  const machine = await porta.forkQuarantined("pnt_parent1", "fork-e");
  fake.stickRevoked(machine.id);
  const verdict = await porta.gate({ fix: true, release: true });
  assert.equal(verdict.state, "REFUSED");
  assert.ok(verdict.refusalReasons.includes("REVOKED_FILE_PRESENT"));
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
  const verdict = await porta.gate({ fix: true, release: true });
  assert.equal(verdict.state, "REFUSED");
  assert.ok(verdict.refusalReasons.includes("CHECKER_NO_ATTESTATION"));
  const view = await fake.getMachine(machine.id);
  assert.equal(view.nets[0]!.egress, "none");
  assert.equal((await fake.listRoutes(machine.id)).length, 0);
});

test("attack: release route failure rolls egress back to none", async () => {
  const { fake, policy } = setup();
  const porta = new Porta({ adapter: fake, policy });
  const machine = await porta.forkQuarantined("pnt_parent1", "fork-g");
  fake.failRoutes(machine.id);
  const verdict = await porta.gate({ fix: true, release: true });
  assert.equal(verdict.state, "RELEASE_FAILED_ROLLED_BACK");
  assert.equal(verdict.release.egressApplied, true);
  assert.equal(verdict.release.rolledBack, true);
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
  const verdict = await second.gate();
  assert.ok(verdict.refusalReasons.includes("SIBLING_IDENTITY_COLLISION"));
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
  const verdict = await porta.gate();
  assert.ok(verdict.refusalReasons.includes("POINT_SECRET_STALE"));
});

test("verdict carries no secret material, no salt, no expected digest", async () => {
  const { fake, policy, salt } = setup();
  fake.guest("mch_parent1").processEnv.API_KEY = "stale-value";
  const porta = new Porta({ adapter: fake, policy });
  await porta.forkQuarantined("pnt_parent1", "fork-j");
  const verdict = await porta.gate({ fix: true, release: true });
  const text = JSON.stringify(verdict) + renderVerdict(verdict);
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
  const verdict = await porta.gate();
  assert.ok(verdict.refusalReasons.includes("PUBLIC_ROUTE_ATTACHED"));
});

test("regression: missing ssh host keys fail closed", async () => {
  const { fake, policy } = setup();
  fake.guest("mch_parent1").sshHostKeyFingerprints = [];
  const porta = new Porta({ adapter: fake, policy });
  await porta.forkQuarantined("pnt_parent1", "fork-no-ssh");
  const verdict = await porta.gate();
  assert.equal(verdict.state, "REFUSED");
  assert.ok(verdict.refusalReasons.includes("SSH_HOST_KEYS_MISSING"));
});

test("regression: missing app id fails closed when parent has one", async () => {
  const { fake, policy } = setup();
  fake.guest("mch_parent1").appId = null;
  const porta = new Porta({ adapter: fake, policy });
  await porta.forkQuarantined("pnt_parent1", "fork-no-appid");
  const verdict = await porta.gate();
  assert.equal(verdict.state, "REFUSED");
  assert.ok(verdict.refusalReasons.includes("APP_ID_MISSING"));
});

test("regression: without app restart, pending env secrets never pass and restart check fails", async () => {
  const { fake, policy } = setup();
  fake.guest("mch_parent1").processEnv.API_KEY = "stale-value";
  policy.app.restartCommand = undefined;
  const porta = new Porta({ adapter: fake, policy });
  await porta.forkQuarantined("pnt_parent1", "fork-no-restart");
  const verdict = await porta.gate({ fix: true, release: true });
  assert.equal(verdict.state, "REFUSED");
  assert.ok(verdict.refusalReasons.includes("PROCESS_NOT_RESTARTED"));
  assert.ok(verdict.refusalReasons.includes("ENV_SECRET_DIGEST_MISMATCH"));
});

test("regression: monotonic guest ticks prove restart even when guest wall clock lags host", async () => {
  const { fake, policy } = setup();
  const baseExecFix = fake.execFix.bind(fake);
  fake.execFix = async (machineId, input) => {
    const out = await baseExecFix(machineId, input);
    const proc = fake.guest(machineId).process;
    if (proc) proc.startTimeMs = Date.now() - 10 * 60_000;
    return out;
  };
  const porta = new Porta({ adapter: fake, policy });
  await porta.forkQuarantined("pnt_parent1", "fork-clock-skew");
  const verdict = await porta.gate({ fix: true, release: true });
  assert.equal(verdict.state, "RELEASED");
});

test("regression: rollback failure reports RELEASE_FAILED_ROLLBACK_FAILED honestly", async () => {
  const { fake, policy } = setup();
  const porta = new Porta({ adapter: fake, policy });
  const machine = await porta.forkQuarantined("pnt_parent1", "fork-rb-fail");
  fake.failRoutes(machine.id);
  fake.failRollback(machine.id);
  const verdict = await porta.gate({ fix: true, release: true });
  assert.equal(verdict.state, "RELEASE_FAILED_ROLLBACK_FAILED");
  assert.equal(verdict.release.egressApplied, true);
  assert.equal(verdict.release.rolledBack, false);
  assert.ok(verdict.release.rollbackError);
  assert.ok(renderVerdict(verdict).includes("Manual check required"));
});

test("regression: empty nets fail closed with NO_NETWORK_ATTACHED", async () => {
  const { fake, policy } = setup();
  const porta = new Porta({ adapter: fake, policy });
  const machine = await porta.forkQuarantined("pnt_parent1", "fork-no-nets");
  fake.dropNets(machine.id);
  const verdict = await porta.gate();
  assert.equal(verdict.state, "REFUSED");
  assert.ok(verdict.refusalReasons.includes("NO_NETWORK_ATTACHED"));
});

test("regression: adopted raw fork on eth0 locks down and releases on eth0", async () => {
  const { fake, policy } = setup();
  policy.release.route = { type: "port", id: "prt_eth0", net: "eth0", port: 8080 };
  const raw = fake.rawFork("pnt_parent1", "raw-eth0", "eth0");
  assert.equal(raw.nets[0]!.egress, "all");
  const porta = new Porta({ adapter: fake, policy });
  porta.adopt(raw.id, "pnt_parent1");
  const refused = await porta.gate();
  assert.equal(refused.state, "REFUSED");
  assert.ok(refused.refusalReasons.includes("EGRESS_NOT_NONE"));

  const released = await porta.gate({ fix: true, release: true });
  assert.equal(released.state, "RELEASED");
  assert.equal(released.release.egressApplied, true);
  assert.equal(released.release.routed, true);
  const view = await fake.getMachine(raw.id);
  assert.deepEqual(view.nets[0]!.egress, policy.release.egress);
});

test("regression: rotated secret passes guard after fix and live digest proof", async () => {
  const { fake, policy, salt } = setup();
  const guard = new PointSecretGuard();
  const meta = await fake.secretMeta("sto_main", "API_KEY");
  guard.register("pnt_parent1", [
    { storeId: "sto_main", name: "API_KEY", version: "v1", lastSetAtCapture: meta.lastSet },
  ]);
  fake.rotateSecret("sto_main", "API_KEY", "rotated-value");
  policy.secrets[0]!.expectedDigest = expectedDigest(salt, "rotated-value");
  const porta = new Porta({ adapter: fake, policy, guard });
  await porta.forkQuarantined("pnt_parent1", "fork-rot-fix");
  const refused = await porta.gate();
  assert.equal(refused.state, "REFUSED");
  assert.ok(refused.refusalReasons.includes("POINT_SECRET_STALE"));
  assert.ok(refused.refusalReasons.includes("ENV_SECRET_DIGEST_MISMATCH"));

  const released = await porta.gate({ fix: true, release: true });
  assert.equal(released.state, "RELEASED");
  assert.ok(!released.refusalReasons.includes("POINT_SECRET_STALE"));
});

test("regression: dead guest during execFix transitions cleanly to REFUSED instead of throwing", async () => {
  const { fake, policy } = setup();
  const porta = new Porta({ adapter: fake, policy });
  const machine = await porta.forkQuarantined("pnt_parent1", "fork-dead-fix");
  await porta.gate();
  fake.killChecker(machine.id);
  await porta.fix();
  const verdict = porta.verdict();
  assert.equal(verdict.state, "REFUSED");
  assert.ok(verdict.refusalReasons.includes("CHECKER_NO_ATTESTATION"));
  assert.ok(verdict.fixes.some((f) => f.includes("guest fixer failed")));
});

test("regression: refused fork with copied ssh host key does not pollute sibling ledger", async () => {
  const { fake, policy } = setup();
  const ledger = new Ledger();
  const porta = new Porta({ adapter: fake, policy, ledger });
  const machine = await porta.forkQuarantined("pnt_parent1", "fork-bad-ssh");
  fake.guest(machine.id).machineId = "fresh-machine-id-only";
  const verdict = await porta.gate();
  assert.equal(verdict.state, "REFUSED");
  assert.ok(verdict.refusalReasons.includes("SSH_HOST_KEY_COLLISION"));
  assert.equal(ledger.entries.filter((e) => e.role === "fork").length, 0);
});

test("regression: env and file secrets sharing the same name do not overwrite proofs", async () => {
  const { fake, policy, salt } = setup();
  fake.seedStore("sto_main", { SHARED: "env-secret-value" });
  fake.seedStore("sto_files", { SHARED: "file-secret-value" });
  fake.guest("mch_parent1").processEnv.SHARED = "env-secret-value";
  fake.guest("mch_parent1").secretFiles["/run/secrets/shared"] = "wrong-file-value";
  policy.secrets = [
    {
      name: "SHARED",
      storeId: "sto_main",
      kind: "env",
      version: "v1",
      policySalt: salt,
      expectedDigest: expectedDigest(salt, "env-secret-value"),
    },
    {
      name: "SHARED",
      storeId: "sto_files",
      kind: "file",
      path: "/run/secrets/shared",
      version: "v1",
      policySalt: salt,
      expectedDigest: expectedDigest(salt, "file-secret-value"),
    },
  ];
  const porta = new Porta({ adapter: fake, policy });
  await porta.forkQuarantined("pnt_parent1", "fork-dup-name");
  const verdict = await porta.gate();
  const envCheck = verdict.checks.find((c) => c.id === "secret-digest:env:SHARED")!;
  const fileCheck = verdict.checks.find((c) => c.id === "secret-digest:file:SHARED")!;
  assert.equal(envCheck.status, "pass");
  assert.equal(fileCheck.status, "fail");
});

test("regression: HMAC validates hex strictly", () => {
  const salt = freshSalt();
  const nonce = freshNonce();
  const digest = expectedDigest(salt, "val");
  assert.equal(verifyProof(nonce, digest, "z".repeat(64)), false);
  assert.equal(verifyProof(nonce, "z".repeat(64), proofFor(salt, nonce, "val")), false);
  assert.equal(verifyProof("", digest, proofFor(salt, nonce, "val")), false);
  assert.throws(() => proofFor("", nonce, "val"));
  assert.throws(() => proofFor("not-hex", nonce, "val"));
  assert.throws(() => proofFor(salt, "abc", "val"));
});

test("regression: importing guest module does not block on stdin", async () => {
  const mod = await import("../src/guest.js");
  assert.equal(typeof mod.gatherGuest, "function");
  assert.equal(typeof mod.fixGuest, "function");
});

test("regression: adopted raw fork egress is locked to none on first refusal before fix", async () => {
  const { fake, policy } = setup();
  const raw = fake.rawFork("pnt_parent1", "raw-lock-now");
  assert.equal(raw.nets[0]!.egress, "all");
  const porta = new Porta({ adapter: fake, policy });
  porta.adopt(raw.id, "pnt_parent1");
  const refused = await porta.gate();
  assert.equal(refused.state, "REFUSED");
  assert.ok(refused.refusalReasons.includes("EGRESS_NOT_NONE"));
  const view = await fake.getMachine(raw.id);
  assert.equal(view.nets[0]!.egress, "none");
});

test("regression: non-adopted drifted fork fails EGRESS_NOT_NONE and locks egress immediately", async () => {
  const { fake, policy } = setup();
  const porta = new Porta({ adapter: fake, policy });
  const machine = await porta.forkQuarantined("pnt_parent1", "fork-drifted");
  await fake.setEgress(machine.id, "main", "all");
  const refused = await porta.gate();
  assert.equal(refused.state, "REFUSED");
  assert.ok(refused.refusalReasons.includes("EGRESS_NOT_NONE"));
  const view = await fake.getMachine(machine.id);
  assert.equal(view.nets[0]!.egress, "none");
});

test("regression: emergency egress lockdown failure does not skip routes or secret-meta checks", async () => {
  const { fake, policy } = setup();
  const raw = fake.rawFork("pnt_parent1", "raw-lock-fail");
  fake.failRollback(raw.id);
  const porta = new Porta({ adapter: fake, policy });
  porta.adopt(raw.id, "pnt_parent1");
  const refused = await porta.gate();
  assert.equal(refused.state, "REFUSED");
  assert.ok(refused.refusalReasons.includes("EGRESS_NOT_NONE"));
  assert.ok(refused.checks.some((c) => c.id === "routes"));
  assert.ok(refused.checks.some((c) => c.id === "secret-meta:API_KEY"));
  assert.ok(refused.fixes.some((f) => f.includes("emergency egress lock failed")));
});

test("regression: release net mismatch fails during check with RELEASE_NET_NOT_FOUND", async () => {
  const { fake, policy } = setup();
  policy.release.route = { type: "port", id: "prt_badnet", net: "eth9", port: 8080 };
  const porta = new Porta({ adapter: fake, policy });
  await porta.forkQuarantined("pnt_parent1", "fork-bad-relnet");
  const refused = await porta.gate();
  assert.equal(refused.state, "REFUSED");
  assert.ok(refused.refusalReasons.includes("RELEASE_NET_NOT_FOUND"));
});

test("regression: renderVerdict escapes pipes and newlines in table cells", () => {
  const rendered = renderVerdict({
    tool: "porta",
    rule: "No fork goes live with its parent identity, stale secrets, or open egress.",
    machineId: "mch_test",
    adopted: false,
    state: "REFUSED",
    startedAt: new Date().toISOString(),
    finishedAt: new Date().toISOString(),
    checks: [
      {
        id: "checker",
        scope: "guest",
        status: "fail",
        reason: "CHECKER_NO_ATTESTATION",
        detail: "bad | stderr\nline two",
      },
    ],
    fixes: [],
    refusalReasons: ["CHECKER_NO_ATTESTATION"],
    release: { attempted: false, egressApplied: false, routed: false, rolledBack: false },
  });
  const row = rendered.split("\n").find((l) => l.startsWith("| checker |"))!;
  assert.ok(row.includes("bad \\| stderr line two"));
  const unescapedPipes = row.match(/(?<!\\)\|/g) ?? [];
  assert.equal(unescapedPipes.length, 5);
});

test("regression: fixGuest handles custom sshHostKeyPaths safely based on ssh-keygen availability", async () => {
  const { fixGuest } = await import("../src/guest.js");
  const dir = mkdtempSync(join(tmpdir(), "porta-ssh-"));
  const machineIdPath = join(dir, "machine-id");
  const privPath = join(dir, "custom_ed25519_key");
  const pubPath = `${privPath}.pub`;
  writeFileSync(machineIdPath, "old-id\n");
  writeFileSync(privPath, "OLD-PRIV\n");
  writeFileSync(pubPath, "ssh-ed25519 OLD-PUB\n");

  let hasKeygen = false;
  try {
    execFileSync("/bin/sh", ["-c", "command -v ssh-keygen"], { stdio: "ignore" });
    hasKeygen = true;
  } catch {
    hasKeygen = false;
  }

  const out = fixGuest({
    machineIdPath,
    sshHostKeyPaths: [pubPath],
    revokedPaths: [],
  });

  if (hasKeygen) {
    assert.ok(existsSync(pubPath));
    assert.notEqual(readFileSync(pubPath, "utf8"), "ssh-ed25519 OLD-PUB\n");
    assert.ok(out.actions.includes("renewed ssh host keys"));
  } else {
    assert.equal(readFileSync(pubPath, "utf8"), "ssh-ed25519 OLD-PUB\n");
    assert.ok(out.failures.some((f) => f.includes("ssh-keygen not found")));
  }
});

test("ssh checker route is excluded from public route checks", async () => {
  const { SdkAdapter } = await import("../src/sdk-adapter.js");
  const client = {
    port: {
      list: async () => [
        { id: "prt_ssh", to: { machine: "mch_efi", port: 22 } },
        { id: "prt_app", to: { machine: "mch_efi", port: 8080 } },
      ],
    },
    host: { list: async () => [] },
  };
  const adapter = new SdkAdapter(client as never, {
    ssh: { host: "127.0.0.1", port: 2222, user: "debian", keyPath: "/tmp/key", routePortId: "prt_ssh" },
  });
  const routes = await adapter.listRoutes("mch_efi");
  assert.deepEqual(routes.map((r) => r.id), ["prt_app"]);
});

async function withStubSsh(
  scriptBody: string,
  fn: (ctx: { readCalls: () => { args: string[]; stdinLen: number }[] }) => Promise<void>,
): Promise<void> {
  const dir = mkdtempSync(join(tmpdir(), "porta-ssh-test-"));
  const logFile = join(dir, "calls.jsonl");
  const sshBin = join(dir, "ssh");
  const stub = `#!/usr/bin/env node
import { appendFileSync } from "node:fs";
const args = process.argv.slice(2);
const cmd = args[args.length - 1] ?? "";
const logFile = ${JSON.stringify(logFile)};
const record = (stdinLen) => appendFileSync(logFile, JSON.stringify({ args, stdinLen }) + "\\n");
${scriptBody}
`;
  writeFileSync(sshBin, stub);
  chmodSync(sshBin, 0o755);
  const prevPath = process.env.PATH ?? "";
  process.env.PATH = `${dir}:${prevPath}`;
  try {
    await fn({
      readCalls: () => {
        if (!existsSync(logFile)) return [];
        return readFileSync(logFile, "utf8")
          .trim()
          .split("\n")
          .filter(Boolean)
          .map((line) => JSON.parse(line) as { args: string[]; stdinLen: number });
      },
    });
  } finally {
    process.env.PATH = prevPath;
    rmSync(dir, { recursive: true, force: true });
  }
}

test("regression: shellQuote escapes spaces, single quotes, command substitution, and semicolons", async () => {
  const { shellQuote } = await import("../src/sdk-adapter.js");
  const samples = [
    "/run/secrets/my token",
    "/tmp/it's-a-key",
    "$(echo injected)",
    "`echo injected`",
    "a;echo injected",
  ];
  for (const sample of samples) {
    const quoted = shellQuote(sample);
    const out = execFileSync("/bin/sh", ["-c", `printf '%s' ${quoted}`], { encoding: "utf8" });
    assert.equal(out, sample);
  }
});

test("regression: listRoutes keeps routePortId visible on non-SSH ports and honors guestPort", async () => {
  const { SdkAdapter } = await import("../src/sdk-adapter.js");
  const client = {
    port: {
      list: async () => [
        { id: "prt_ssh", to: { machine: "mch_efi", port: 8080 } },
        { id: "prt_ssh_alt", to: { machine: "mch_efi", port: 2222 } },
      ],
    },
    host: { list: async () => [] },
  };
  const misconfigured = new SdkAdapter(client as never, {
    ssh: { host: "127.0.0.1", port: 2222, user: "debian", keyPath: "/tmp/key", routePortId: "prt_ssh" },
  });
  const kept = await misconfigured.listRoutes("mch_efi");
  assert.deepEqual(kept.map((r) => r.id), ["prt_ssh", "prt_ssh_alt"]);

  const customPort = new SdkAdapter(client as never, {
    ssh: {
      host: "127.0.0.1",
      port: 2222,
      user: "debian",
      keyPath: "/tmp/key",
      routePortId: "prt_ssh_alt",
      guestPort: 2222,
    },
  });
  const filtered = await customPort.listRoutes("mch_efi");
  assert.deepEqual(filtered.map((r) => r.id), ["prt_ssh"]);
});

test("regression: EFI applySecrets uses hardened ssh flags, atomic umask 077 write, and never leaks secret values on failure", async () => {
  const { SdkAdapter, shellQuote } = await import("../src/sdk-adapter.js");
  const sentinel = "FAKE_TEST_SECRET_VALUE_987654";
  const secretPath = "/run/secrets/it's $(not-cmd)";
  const client = {
    machine: {
      get: async () => ({ id: "mch_efi", kind: "efi" }),
    },
  };

  await withStubSsh(
    `
let bytes = 0;
process.stdin.on("data", (chunk) => { bytes += chunk.length; });
process.stdin.on("end", () => {
  record(bytes);
  if (process.env.STUB_FAIL === "1") {
    process.stderr.write("line1\\npermission denied on secret dir\\n");
    process.exit(1);
  }
  process.exit(0);
});
`,
    async ({ readCalls }) => {
      const adapter = new SdkAdapter(client as never, {
        ssh: {
          host: "127.0.0.1",
          port: 2222,
          user: "debian",
          keyPath: "/tmp/key",
          secretValues: { TOKEN: sentinel },
        },
      });
      delete process.env.STUB_FAIL;
      await adapter.applySecrets("mch_efi", [], [{ path: secretPath, storeId: "sto_main", name: "TOKEN" }]);
      const calls = readCalls();
      assert.equal(calls.length, 1);
      const args = calls[0]!.args;
      const cmd = args[args.length - 1]!;
      assert.ok(args.includes("BatchMode=yes"));
      assert.ok(args.includes("IdentitiesOnly=yes"));
      const sepIdx = args.indexOf("--");
      assert.ok(sepIdx > 0);
      assert.equal(args[sepIdx + 1], "debian@127.0.0.1");
      assert.ok(cmd.includes("umask 077"));
      assert.ok(cmd.includes("mktemp"));
      assert.ok(cmd.includes("chmod 400"));
      assert.ok(cmd.includes("mv -f"));
      assert.ok(cmd.includes(shellQuote(secretPath)));
      assert.ok(!args.join(" ").includes(sentinel));
      assert.equal(calls[0]!.stdinLen, sentinel.length);

      process.env.STUB_FAIL = "1";
      try {
        await assert.rejects(
          () => adapter.applySecrets("mch_efi", [], [{ path: secretPath, storeId: "sto_main", name: "TOKEN" }]),
          (error: Error) => {
            assert.ok(error.message.includes("efi secret write failed for TOKEN (exit 1)"));
            assert.ok(error.message.includes("permission denied on secret dir"));
            assert.ok(!error.message.includes(sentinel));
            return true;
          },
        );
      } finally {
        delete process.env.STUB_FAIL;
      }

      const badUserAdapter = new SdkAdapter(client as never, {
        ssh: { host: "127.0.0.1", port: 2222, user: "-oProxyCommand=bad", keyPath: "/tmp/key", secretValues: { TOKEN: sentinel } },
      });
      await assert.rejects(
        () => badUserAdapter.applySecrets("mch_efi", [], [{ path: "/run/secrets/token", storeId: "sto_main", name: "TOKEN" }]),
        /must not start with '-'/,
      );
    },
  );
});

test("regression: EFI execChecker fails fast on ssh exit 255 without EPIPE crash", async () => {
  const { SdkAdapter } = await import("../src/sdk-adapter.js");
  const client = {
    machine: {
      get: async () => ({ id: "mch_efi", kind: "efi" }),
    },
  };
  const largeInput = {
    runNonce: freshNonce(),
    machineIdPath: "/etc/machine-id",
    sshHostKeyPaths: [],
    generationIdPath: "/run/porta/generation-id",
    processMatch: "x".repeat(1_500_000),
    secrets: [],
    revokedPaths: [],
  };

  await withStubSsh(
    `
record(0);
if (process.env.STUB_PROBE_OK === "1" && cmd.includes("echo present")) {
  process.stdout.write("present\\n");
  process.exit(0);
}
process.stderr.write("ssh: connect failed\\n");
process.exit(255);
`,
    async ({ readCalls }) => {
      delete process.env.STUB_PROBE_OK;
      const failProbeAdapter = new SdkAdapter(client as never, {
        ssh: { host: "127.0.0.1", port: 2222, user: "debian", keyPath: "/tmp/key" },
      });
      await assert.rejects(
        () => failProbeAdapter.execChecker("mch_efi", largeInput),
        /ssh guest check failed \(exit 255\): ssh: connect failed/,
      );
      assert.equal(readCalls().length, 1);

      process.env.STUB_PROBE_OK = "1";
      try {
        const failExecAdapter = new SdkAdapter(client as never, {
          ssh: { host: "127.0.0.1", port: 2222, user: "debian", keyPath: "/tmp/key" },
        });
        await assert.rejects(
          () => failExecAdapter.execChecker("mch_efi", largeInput),
          /guest check exited 255: ssh: connect failed/,
        );
      } finally {
        delete process.env.STUB_PROBE_OK;
      }
    },
  );
});

test("regression: EFI execChecker enforces timeoutMs with a clear timeout error", async () => {
  const { SdkAdapter } = await import("../src/sdk-adapter.js");
  const client = {
    machine: {
      get: async () => ({ id: "mch_efi", kind: "efi" }),
    },
  };
  await withStubSsh(
    `
record(0);
setTimeout(() => process.exit(0), 5000);
`,
    async () => {
      const adapter = new SdkAdapter(client as never, {
        ssh: { host: "127.0.0.1", port: 2222, user: "debian", keyPath: "/tmp/key", timeoutMs: 150 },
      });
      await assert.rejects(
        () =>
          adapter.execChecker("mch_efi", {
            runNonce: freshNonce(),
            machineIdPath: "/etc/machine-id",
            sshHostKeyPaths: [],
            generationIdPath: "/run/porta/generation-id",
            secrets: [],
            revokedPaths: [],
          }),
        /ssh command timed out after 150ms/,
      );
    },
  );
});

test("regression: EFI ensureGuestInstalledSsh writes guest.js last and caches machineId", async () => {
  const { SdkAdapter } = await import("../src/sdk-adapter.js");
  const client = {
    machine: {
      get: async () => ({ id: "mch_efi_1", kind: "efi" }),
    },
  };
  await withStubSsh(
    `
let bytes = 0;
process.stdin.on("data", (chunk) => { bytes += chunk.length; });
process.stdin.on("end", () => {
  record(bytes);
  if (cmd.includes("echo present")) {
    process.stdout.write("missing\\n");
  } else if (cmd.includes("sudo node ")) {
    process.stdout.write("{}\\n");
  }
  process.exit(0);
});
`,
    async ({ readCalls }) => {
      const adapter = new SdkAdapter(client as never, {
        ssh: { host: "127.0.0.1", port: 2222, user: "debian", keyPath: "/tmp/key" },
      });
      const input = {
        runNonce: freshNonce(),
        machineIdPath: "/etc/machine-id",
        sshHostKeyPaths: [],
        generationIdPath: "/run/porta/generation-id",
        secrets: [],
        revokedPaths: [],
      };
      await adapter.execChecker("mch_efi_1", input);
      const firstCalls = readCalls();
      assert.equal(firstCalls.length, 6);
      assert.ok(firstCalls[0]!.args.at(-1)!.includes("echo present"));
      const installCmds = firstCalls.slice(1, 5).map((c) => c.args.at(-1)!);
      assert.ok(installCmds[0]!.includes("package.json"));
      assert.ok(installCmds[1]!.includes("hmac.js"));
      assert.ok(installCmds[2]!.includes("checker.js"));
      assert.ok(installCmds[3]!.includes("guest.js"));
      assert.ok(firstCalls[5]!.args.at(-1)!.includes("sudo node '/opt/porta/guest.js' check"));

      await adapter.execChecker("mch_efi_1", input);
      const allCalls = readCalls();
      assert.equal(allCalls.length, 7);
      assert.ok(allCalls[6]!.args.at(-1)!.includes("sudo node '/opt/porta/guest.js' check"));
    },
  );
});
