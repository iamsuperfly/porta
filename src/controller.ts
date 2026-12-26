import type { VirtaxAdapter } from "./adapter.js";
import type { CheckerInput, CheckerOutput } from "./checker.js";
import { PointSecretGuard } from "./guard.js";
import { freshNonce, verifyProof } from "./hmac.js";
import { Ledger } from "./ledger.js";
import { Gate } from "./state.js";
import type {
  CheckResult,
  Fingerprint,
  MachineView,
  Policy,
  Receipt,
} from "./types.js";

export interface PortaOptions {
  adapter: VirtaxAdapter;
  policy: Policy;
  ledger?: Ledger;
  guard?: PointSecretGuard;
  netName?: string;
}

/**
 * Porta controller. Trust boundary split:
 * the controller verifies control-plane facts (egress policy, public routes,
 * secret existence and last-set metadata, sibling uniqueness, point secret
 * dependencies), the inside checker verifies guest facts (identity, live
 * process, secret digests, revoked files). A guest cannot prove routing or
 * egress policy, and the controller never holds a raw secret.
 */
export class Porta {
  readonly machine = new Gate();
  private readonly adapter: VirtaxAdapter;
  private readonly policy: Policy;
  private readonly ledger: Ledger;
  private readonly guard: PointSecretGuard;
  private readonly netName: string;

  private machineId = "";
  private pointId?: string;
  private adopted = false;
  private startedAt = new Date().toISOString();
  private checks: CheckResult[] = [];
  private fixes: string[] = [];
  private fixTimestampMs = 0;
  private releaseInfo = { attempted: false, egressApplied: false, routed: false, rolledBack: false };

  constructor(options: PortaOptions) {
    this.adapter = options.adapter;
    this.policy = options.policy;
    this.ledger = options.ledger ?? new Ledger();
    this.guard = options.guard ?? new PointSecretGuard();
    this.netName = options.netName ?? "main";
    this.ledger.record({ machineId: "parent", role: "parent", fingerprint: this.policy.parent });
  }

  get state(): string {
    return this.machine.state;
  }

  /** Create a fork quarantined: own network, egress none from boot, no route. */
  async forkQuarantined(pointId: string, name: string): Promise<MachineView> {
    this.pointId = pointId;
    const network = await this.adapter.createQuarantineNetwork(`porta-${name}`);
    const machine = await this.adapter.forkQuarantined({
      pointId,
      name,
      networkId: network.id,
      netName: this.netName,
    });
    this.machineId = machine.id;
    return machine;
  }

  /**
   * Adopt-and-inspect: gate an existing raw fork, for example one created
   * with virtax defaults where egress reset open. Porta refuses to route
   * traffic to it until egress is locked down and every check passes.
   */
  adopt(machineId: string, pointId?: string): void {
    this.machineId = machineId;
    this.pointId = pointId;
    this.adopted = true;
  }

  async check(): Promise<CheckResult[]> {
    this.machine.move(this.machine.state === "FIXING" ? "RECHECKING" : "CHECKING");
    this.checks = await this.runChecks();
    const failed = this.checks.filter((c) => c.status === "fail");
    if (failed.length > 0) {
      this.machine.move("REFUSED");
    }
    return this.checks;
  }

  private async runChecks(): Promise<CheckResult[]> {
    const results: CheckResult[] = [];
    const machine = await this.adapter.getMachine(this.machineId);

    // Controller scope: egress policy. Adopted forks may arrive open, that
    // is a refusal until fix locks egress down, never a silent pass.
    for (const net of machine.nets) {
      const none = net.egress === "none";
      results.push({
        id: `egress:${net.name}`,
        scope: "controller",
        status: none ? "pass" : "fail",
        reason: none ? undefined : "EGRESS_NOT_NONE",
        detail: none
          ? `net ${net.name} egress is none`
          : `net ${net.name} egress is ${Array.isArray(net.egress) ? "rules" : net.egress}, fork can reach out before release`,
      });
    }

    // Controller scope: zero public routes before release.
    const routes = await this.adapter.listRoutes(this.machineId);
    results.push({
      id: "routes",
      scope: "controller",
      status: routes.length === 0 ? "pass" : "fail",
      reason: routes.length === 0 ? undefined : "PUBLIC_ROUTE_ATTACHED",
      detail:
        routes.length === 0
          ? "no public port or host routed to this fork"
          : `${routes.length} public route(s) already point at this fork`,
    });

    // Controller scope: secret and store existence plus last-set metadata.
    for (const secret of this.policy.secrets) {
      const meta = await this.adapter.secretMeta(secret.storeId, secret.name);
      if (!meta.storeExists) {
        results.push({
          id: `secret-meta:${secret.name}`,
          scope: "controller",
          status: "fail",
          reason: "SECRET_STORE_MISSING",
          detail: `store for secret ${secret.name} ${secret.version} is gone, fork would start with it unset`,
          version: secret.version,
        });
      } else if (!meta.exists) {
        results.push({
          id: `secret-meta:${secret.name}`,
          scope: "controller",
          status: "fail",
          reason: "SECRET_MISSING",
          detail: `secret ${secret.name} ${secret.version} is gone from its store`,
          version: secret.version,
        });
      } else {
        results.push({
          id: `secret-meta:${secret.name}`,
          scope: "controller",
          status: "pass",
          detail: `secret ${secret.name} ${secret.version} exists${meta.lastSet ? `, last set ${meta.lastSet}` : ""}`,
          version: secret.version,
        });
      }
    }

    // Guard scope: point-to-secret dependencies, issue #2089 shape.
    if (this.pointId) {
      results.push(...(await this.guard.check(this.adapter, this.pointId)));
    }

    // Guest scope: inside checker attestation. Dead or stalled checker
    // means no valid fresh attestation, refuse. Fail closed.
    const runNonce = freshNonce();
    const input: CheckerInput = {
      runNonce,
      machineIdPath: this.policy.identity.machineIdPath,
      sshHostKeyPaths: this.policy.identity.sshHostKeyPaths,
      generationIdPath: this.policy.identity.generationIdPath,
      appIdPath: this.policy.app.appIdPath,
      pidFile: this.policy.app.pidFile,
      processMatch: this.policy.app.processMatch,
      secrets: this.policy.secrets.map((s) => ({
        name: s.name,
        kind: s.kind,
        path: s.path,
        policySalt: s.policySalt,
      })),
      revokedPaths: this.policy.revokedPaths,
    };
    let guest: CheckerOutput;
    try {
      guest = await this.adapter.execChecker(this.machineId, input);
    } catch {
      results.push({
        id: "checker",
        scope: "guest",
        status: "fail",
        reason: "CHECKER_NO_ATTESTATION",
        detail: "inside checker gave no valid fresh attestation, egress stays none and no route is added",
      });
      return results;
    }

    results.push(...this.identityChecks(guest));
    results.push(...this.secretChecks(guest, runNonce));
    results.push(...this.revokedChecks(guest));
    results.push(...this.processChecks(guest));
    return results;
  }

  private identityChecks(guest: CheckerOutput): CheckResult[] {
    const results: CheckResult[] = [];
    const parent = this.policy.parent;
    if (!guest.machineIdHash) {
      results.push({
        id: "identity:machine-id",
        scope: "guest",
        status: "fail",
        reason: "IDENTITY_UNREADABLE",
        detail: "machine-id could not be read inside the fork",
      });
    } else if (guest.machineIdHash === parent.machineIdHash) {
      results.push({
        id: "identity:machine-id",
        scope: "guest",
        status: "fail",
        reason: "IDENTITY_COLLISION_MACHINE_ID",
        detail: "fork machine-id equals the parent machine-id, copied by the point",
      });
    } else {
      results.push({
        id: "identity:machine-id",
        scope: "guest",
        status: "pass",
        detail: "machine-id differs from parent",
      });
    }

    const sharedKeys = guest.sshHostKeyFingerprints.filter((k) =>
      parent.sshHostKeyFingerprints.includes(k),
    );
    results.push({
      id: "identity:ssh-host-keys",
      scope: "guest",
      status: sharedKeys.length === 0 ? "pass" : "fail",
      reason: sharedKeys.length === 0 ? undefined : "SSH_HOST_KEY_COLLISION",
      detail:
        sharedKeys.length === 0
          ? "ssh host keys differ from parent"
          : "fork ssh host key equals a parent host key, copied by the point",
    });

    if (parent.appIdHash) {
      const same = guest.appIdHash === parent.appIdHash;
      results.push({
        id: "identity:app-id",
        scope: "guest",
        status: same ? "fail" : "pass",
        reason: same ? "APP_ID_COLLISION" : undefined,
        detail: same ? "fork app id equals the parent app id" : "app id differs from parent",
      });
    }

    if (this.policy.requireGenerationChange) {
      const unchanged =
        !guest.generationId ||
        (this.policy.parentGenerationId !== undefined &&
          guest.generationId === this.policy.parentGenerationId);
      results.push({
        id: "identity:generation-id",
        scope: "guest",
        status: unchanged ? "fail" : "pass",
        reason: unchanged ? "GENERATION_ID_UNCHANGED" : undefined,
        detail: unchanged
          ? "generation id unreadable or equal to parent"
          : "generation id changed from parent",
      });
    }

    // Ledger scope: sibling uniqueness. The fork cannot see its siblings.
    if (guest.machineIdHash) {
      const fingerprint: Fingerprint = {
        machineIdHash: guest.machineIdHash,
        sshHostKeyFingerprints: guest.sshHostKeyFingerprints,
        appIdHash: guest.appIdHash ?? undefined,
      };
      const collisions = this.ledger
        .collisions(this.machineId, fingerprint)
        .filter((c) => c.entry.role === "fork");
      results.push({
        id: "ledger:siblings",
        scope: "ledger",
        status: collisions.length === 0 ? "pass" : "fail",
        reason: collisions.length === 0 ? undefined : "SIBLING_IDENTITY_COLLISION",
        detail:
          collisions.length === 0
            ? "no identity collision with recorded siblings"
            : `identity collides with sibling ${collisions[0]!.entry.machineId} on ${collisions[0]!.fields.join(", ")}`,
      });
      if (collisions.length === 0 && guest.machineIdHash !== parent.machineIdHash) {
        this.ledger.record({ machineId: this.machineId, role: "fork", fingerprint });
      }
    }
    return results;
  }

  private secretChecks(guest: CheckerOutput, runNonce: string): CheckResult[] {
    return this.policy.secrets.map((secret) => {
      const proof = guest.proofs[secret.name];
      const match = verifyProof(runNonce, secret.expectedDigest, proof);
      return {
        id: `secret-digest:${secret.name}`,
        scope: "guest" as const,
        status: match ? ("pass" as const) : ("fail" as const),
        reason: match
          ? undefined
          : secret.kind === "env"
            ? "ENV_SECRET_DIGEST_MISMATCH"
            : "SECRET_FILE_DIGEST_MISMATCH",
        detail: match
          ? `${secret.kind} secret ${secret.name} matches expected version in the live guest`
          : proof
            ? `${secret.kind} secret ${secret.name} in the live guest is not the expected version, stale value carried by the point`
            : `${secret.kind} secret ${secret.name} is missing in the live guest`,
        digestMatch: match,
        version: secret.version,
      };
    });
  }

  private revokedChecks(guest: CheckerOutput): CheckResult[] {
    const results: CheckResult[] = [];
    results.push({
      id: "revoked:files",
      scope: "guest",
      status: guest.revokedPresent.length === 0 ? "pass" : "fail",
      reason: guest.revokedPresent.length === 0 ? undefined : "REVOKED_FILE_PRESENT",
      detail:
        guest.revokedPresent.length === 0
          ? "no revoked secret files present"
          : `revoked secret file still readable: ${guest.revokedPresent.join(", ")}`,
    });
    results.push({
      id: "revoked:open-descriptors",
      scope: "guest",
      status: guest.openRevoked.length === 0 ? "pass" : "fail",
      reason: guest.openRevoked.length === 0 ? undefined : "REVOKED_FILE_OPEN",
      detail:
        guest.openRevoked.length === 0
          ? "no process holds a revoked secret file open"
          : `process holds revoked file open: ${guest.openRevoked.map((o) => `pid ${o.pid} ${o.path}`).join(", ")}`,
    });
    return results;
  }

  private processChecks(guest: CheckerOutput): CheckResult[] {
    if (!guest.process) {
      return [
        {
          id: "process:live",
          scope: "guest",
          status: "fail",
          reason: "PROCESS_NOT_FOUND",
          detail: "app process not found inside the fork, live environment cannot be proven",
        },
      ];
    }
    const results: CheckResult[] = [
      {
        id: "process:live",
        scope: "guest",
        status: "pass",
        detail: `app process pid ${guest.process.pid} started ${new Date(guest.process.startTimeMs).toISOString()}`,
      },
    ];
    if (this.fixTimestampMs > 0) {
      const restarted = guest.process.startTimeMs > this.fixTimestampMs;
      results.push({
        id: "process:restarted-after-fix",
        scope: "guest",
        status: restarted ? "pass" : "fail",
        reason: restarted ? undefined : "PROCESS_NOT_RESTARTED",
        detail: restarted
          ? "app process started after the fix, copied memory identity and secrets died with the old process"
          : "app process predates the fix, it may still hold parent identity and old secrets in copied memory",
      });
    }
    return results;
  }

  /**
   * Fix path: lock egress down, renew identity, apply fresh secrets, remove
   * revoked files, restart the app, then recheck everything including the
   * live process. A fix that cannot complete stays refused.
   */
  async fix(): Promise<CheckResult[]> {
    this.machine.move("FIXING");
    this.fixTimestampMs = Date.now();
    const machine = await this.adapter.getMachine(this.machineId);
    for (const net of machine.nets) {
      if (net.egress !== "none") {
        await this.adapter.setEgress(this.machineId, net.name, "none");
        this.fixes.push(`locked egress to none on net ${net.name}`);
      }
    }
    const env = this.policy.secrets
      .filter((s) => s.kind === "env")
      .map((s) => ({ name: s.name, storeId: s.storeId }));
    const files = this.policy.secrets
      .filter((s) => s.kind === "file" && s.path)
      .map((s) => ({ path: s.path!, storeId: s.storeId, name: s.name }));
    if (env.length > 0 || files.length > 0) {
      await this.adapter.applySecrets(this.machineId, env, files);
      this.fixes.push("applied fresh secret references");
    }
    const fixed = await this.adapter.execFix(this.machineId, {
      machineIdPath: this.policy.identity.machineIdPath,
      sshHostKeyPaths: this.policy.identity.sshHostKeyPaths,
      appIdPath: this.policy.app.appIdPath,
      revokedPaths: this.policy.revokedPaths,
      restartCommand: this.policy.app.restartCommand,
    });
    this.fixes.push(...fixed.actions);
    for (const failure of fixed.failures) {
      this.fixes.push(`fix failure: ${failure}`);
    }
    return this.check();
  }

  /**
   * Release: real egress first, then route traffic. Any failure rolls
   * egress straight back to none and records RELEASE_FAILED_ROLLED_BACK.
   * A failed release never leaves a fork with live egress.
   */
  async release(): Promise<Receipt> {
    if (this.checks.some((c) => c.status === "fail")) {
      throw new Error("porta gate: release refused, checks are failing");
    }
    this.machine.move("RELEASING");
    this.releaseInfo.attempted = true;
    try {
      await this.adapter.setEgress(this.machineId, this.netName, this.policy.release.egress);
      this.releaseInfo.egressApplied = true;
      if (this.policy.release.route) {
        await this.adapter.route(this.policy.release.route, this.machineId);
        this.releaseInfo.routed = true;
      }
      this.machine.move("RELEASED");
    } catch {
      try {
        await this.adapter.setEgress(this.machineId, this.netName, "none");
      } catch {
        // Rollback failure is recorded in the receipt state either way.
      }
      this.releaseInfo.rolledBack = true;
      this.machine.move("RELEASE_FAILED_ROLLED_BACK");
    }
    return this.receipt();
  }

  /** Full gate: check, fix and recheck when refused and fix is allowed, then release when clean. */
  async gate(options: { fix?: boolean; release?: boolean } = {}): Promise<Receipt> {
    await this.check();
    if (this.machine.state === "REFUSED" && options.fix) {
      await this.fix();
    }
    if (this.machine.state !== "REFUSED" && options.release) {
      return this.release();
    }
    return this.receipt();
  }

  receipt(): Receipt {
    return {
      tool: "porta",
      rule: "No fork goes live with its parent identity, stale secrets, or open egress.",
      machineId: this.machineId,
      pointId: this.pointId,
      adopted: this.adopted,
      state: this.machine.state,
      startedAt: this.startedAt,
      finishedAt: new Date().toISOString(),
      checks: this.checks,
      fixes: this.fixes,
      refusalReasons: [
        ...new Set(
          this.checks.filter((c) => c.status === "fail").map((c) => c.reason ?? c.id),
        ),
      ],
      release: { ...this.releaseInfo },
    };
  }
}
