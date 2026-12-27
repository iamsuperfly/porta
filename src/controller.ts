import type { VirtaxAdapter } from "./adapter.js";
import { secretTargetKey, type CheckerInput, type CheckerOutput } from "./checker.js";
import { PointSecretGuard } from "./guard.js";
import { freshNonce, verifyProof } from "./hmac.js";
import { Ledger } from "./ledger.js";
import { Gate } from "./state.js";
import type {
  CheckResult,
  Fingerprint,
  MachineView,
  Policy,
  Verdict,
  SecretExpectation,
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
  private lastMachineNets: string[] = [];
  private preFixProcess: { pid: number; startTicks: number } | null = null;
  private fixTimestampMs = 0;
  private fixGuestTicks: number | null = null;
  private fixApplied = false;
  private releaseInfo: Verdict["release"] = {
    attempted: false,
    egressApplied: false,
    routed: false,
    rolledBack: false,
  };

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

  private requireMachineId(): string {
    if (!this.machineId) {
      throw new Error("porta gate: no machine attached; call forkQuarantined() or adopt() first");
    }
    return this.machineId;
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
    this.requireMachineId();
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
    const machineId = this.requireMachineId();

    try {
      const machine = await this.adapter.getMachine(machineId);
      this.lastMachineNets = machine.nets.map((n) => n.name);

      // Controller scope: egress policy. Empty nets fail closed.
      if (machine.nets.length === 0) {
        results.push({
          id: "egress:none",
          scope: "controller",
          status: "fail",
          reason: "NO_NETWORK_ATTACHED",
          detail: "machine has no network interfaces attached",
        });
      } else {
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

        const configuredReleaseNet = this.policy.release.netName ?? this.policy.release.route?.net;
        if (configuredReleaseNet && !this.lastMachineNets.includes(configuredReleaseNet)) {
          results.push({
            id: `release-net:${configuredReleaseNet}`,
            scope: "controller",
            status: "fail",
            reason: "RELEASE_NET_NOT_FOUND",
            detail: `release net ${configuredReleaseNet} not found on machine (available: ${this.lastMachineNets.join(", ")})`,
          });
        }

        // Record open egress above, then lock any open net down immediately
        // (adopted raw fork or drifted net). Isolated try/catch ensures a
        // lockdown failure never aborts remaining control-plane checks.
        for (const net of machine.nets) {
          if (net.egress !== "none") {
            try {
              await this.adapter.setEgress(machineId, net.name, "none");
              this.fixes.push(`locked egress to none on net ${net.name}`);
            } catch (lockError) {
              this.fixes.push(
                `fix failure: emergency egress lock failed on net ${net.name}: ${(lockError as Error).message}`,
              );
            }
          }
        }
      }

      // Controller scope: zero public routes before release.
      const routes = await this.adapter.listRoutes(machineId);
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
    } catch (error) {
      results.push({
        id: "control-plane",
        scope: "controller",
        status: "fail",
        reason: "CONTROL_PLANE_ERROR",
        detail: `control-plane check failed: ${(error as Error).message}`,
      });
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
        key: secretTargetKey(s),
        name: s.name,
        kind: s.kind,
        path: s.path,
        policySalt: s.policySalt,
      })),
      revokedPaths: this.policy.revokedPaths,
    };

    const remediated = new Set<string>();
    let guest: CheckerOutput | null = null;
    try {
      guest = await this.adapter.execChecker(machineId, input);
    } catch (error) {
      results.push({
        id: "checker",
        scope: "guest",
        status: "fail",
        reason: "CHECKER_NO_ATTESTATION",
        detail: `inside checker gave no valid fresh attestation (${(error as Error).message}), egress stays none and no route is added`,
      });
    }

    if (guest) {
      if (!this.fixApplied && guest.process) {
        this.preFixProcess = {
          pid: guest.process.pid,
          startTicks: guest.process.startTicks,
        };
      }
      const secretResults = this.secretChecks(guest, runNonce);
      if (this.fixApplied) {
        this.collectRemediated(secretResults, remediated);
      }
      results.push(...this.identityChecks(guest));
      results.push(...secretResults);
      results.push(...this.revokedChecks(guest));
      results.push(...this.processChecks(guest));
    }

    // Guard scope: point-to-secret dependencies, issue #2089 shape.
    // Rotated dependencies pass once every matching secret digest is verified live in the guest.
    if (this.pointId) {
      try {
        results.push(...(await this.guard.check(this.adapter, this.pointId, remediated)));
      } catch (error) {
        results.push({
          id: "control-plane:guard",
          scope: "controller",
          status: "fail",
          reason: "CONTROL_PLANE_ERROR",
          detail: `point-to-secret guard check failed: ${(error as Error).message}`,
        });
      }
    }

    return results;
  }

  private collectRemediated(secretResults: CheckResult[], out: Set<string>): void {
    const groups = new Map<string, boolean[]>();
    for (let i = 0; i < this.policy.secrets.length; i += 1) {
      const secret = this.policy.secrets[i]!;
      const res = secretResults[i]!;
      const key = `${secret.storeId}:${secret.name}`;
      const list = groups.get(key) ?? [];
      list.push(res.status === "pass");
      groups.set(key, list);
    }
    for (const [key, statuses] of groups) {
      if (statuses.length > 0 && statuses.every(Boolean)) {
        out.add(key);
      }
    }
  }

  private identityChecks(guest: CheckerOutput): CheckResult[] {
    const results: CheckResult[] = [];
    const parent = this.policy.parent;
    let allIdentityPassed = true;

    if (!guest.machineIdHash) {
      allIdentityPassed = false;
      results.push({
        id: "identity:machine-id",
        scope: "guest",
        status: "fail",
        reason: "IDENTITY_UNREADABLE",
        detail: "machine-id could not be read inside the fork",
      });
    } else if (guest.machineIdHash === parent.machineIdHash) {
      allIdentityPassed = false;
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

    if (parent.sshHostKeyFingerprints.length > 0 && guest.sshHostKeyFingerprints.length === 0) {
      allIdentityPassed = false;
      results.push({
        id: "identity:ssh-host-keys",
        scope: "guest",
        status: "fail",
        reason: "SSH_HOST_KEYS_MISSING",
        detail: "ssh host keys are missing or unreadable inside the fork",
      });
    } else {
      const sharedKeys = guest.sshHostKeyFingerprints.filter((k) =>
        parent.sshHostKeyFingerprints.includes(k),
      );
      if (sharedKeys.length > 0) allIdentityPassed = false;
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
    }

    if (parent.appIdHash) {
      if (!guest.appIdHash) {
        allIdentityPassed = false;
        results.push({
          id: "identity:app-id",
          scope: "guest",
          status: "fail",
          reason: "APP_ID_MISSING",
          detail: "app id is missing or unreadable inside the fork",
        });
      } else {
        const same = guest.appIdHash === parent.appIdHash;
        if (same) allIdentityPassed = false;
        results.push({
          id: "identity:app-id",
          scope: "guest",
          status: same ? "fail" : "pass",
          reason: same ? "APP_ID_COLLISION" : undefined,
          detail: same ? "fork app id equals the parent app id" : "app id differs from parent",
        });
      }
    }

    if (this.policy.requireGenerationChange) {
      const unchanged =
        !guest.generationId ||
        (this.policy.parentGenerationId !== undefined &&
          guest.generationId === this.policy.parentGenerationId);
      if (unchanged) allIdentityPassed = false;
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
      if (collisions.length > 0) allIdentityPassed = false;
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
      // Only record accepted fork identities so refused forks never pollute the ledger.
      if (allIdentityPassed) {
        this.ledger.record({ machineId: this.machineId, role: "fork", fingerprint });
      }
    }
    return results;
  }

  private secretCheckId(secret: SecretExpectation, nameCounts: Map<string, number>): string {
    return (nameCounts.get(secret.name) ?? 0) > 1
      ? `secret-digest:${secret.kind}:${secret.name}`
      : `secret-digest:${secret.name}`;
  }

  private secretChecks(guest: CheckerOutput, runNonce: string): CheckResult[] {
    const nameCounts = new Map<string, number>();
    for (const secret of this.policy.secrets) {
      nameCounts.set(secret.name, (nameCounts.get(secret.name) ?? 0) + 1);
    }
    return this.policy.secrets.map((secret) => {
      const targetKey = secretTargetKey(secret);
      const proof = guest.proofs[targetKey];
      const match = verifyProof(runNonce, secret.expectedDigest, proof);
      return {
        id: this.secretCheckId(secret, nameCounts),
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
    if (this.fixApplied) {
      let restarted: boolean;
      if (this.preFixProcess) {
        const replaced =
          guest.process.pid !== this.preFixProcess.pid ||
          guest.process.startTicks > this.preFixProcess.startTicks;
        const afterFix =
          this.fixGuestTicks === null || guest.process.startTicks >= this.fixGuestTicks;
        restarted = replaced && afterFix;
      } else if (this.fixGuestTicks !== null) {
        restarted = guest.process.startTicks >= this.fixGuestTicks;
      } else {
        restarted = guest.process.startTimeMs > this.fixTimestampMs;
      }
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
    const machineId = this.requireMachineId();
    this.machine.move("FIXING");
    this.fixApplied = true;
    this.fixTimestampMs = Date.now();
    this.fixGuestTicks = null;

    try {
      const machine = await this.adapter.getMachine(machineId);
      for (const net of machine.nets) {
        if (net.egress !== "none") {
          await this.adapter.setEgress(machineId, net.name, "none");
          this.fixes.push(`locked egress to none on net ${net.name}`);
        }
      }
    } catch (error) {
      this.fixes.push(`fix failure: egress lockdown failed: ${(error as Error).message}`);
    }

    const env = this.policy.secrets
      .filter((s) => s.kind === "env")
      .map((s) => ({ name: s.name, storeId: s.storeId }));
    const files = this.policy.secrets
      .filter((s) => s.kind === "file" && s.path)
      .map((s) => ({ path: s.path!, storeId: s.storeId, name: s.name }));
    if (env.length > 0 || files.length > 0 || this.policy.revokedPaths.length > 0) {
      try {
        await this.adapter.applySecrets(machineId, env, files);
        this.fixes.push("applied fresh secret references");
      } catch (error) {
        this.fixes.push(`fix failure: apply secrets failed: ${(error as Error).message}`);
      }
    }

    try {
      const fixed = await this.adapter.execFix(machineId, {
        machineIdPath: this.policy.identity.machineIdPath,
        sshHostKeyPaths: this.policy.identity.sshHostKeyPaths,
        appIdPath: this.policy.app.appIdPath,
        revokedPaths: this.policy.revokedPaths,
        restartCommand: this.policy.app.restartCommand,
      });
      this.fixGuestTicks = fixed.guestFixTicks ?? null;
      this.fixes.push(...fixed.actions);
      for (const failure of fixed.failures) {
        this.fixes.push(`fix failure: ${failure}`);
      }
    } catch (error) {
      this.fixes.push(`fix failure: guest fixer failed: ${(error as Error).message}`);
    }

    return this.check();
  }

  /**
   * Release: real egress first, then route traffic. Any failure rolls
   * egress straight back to none and records RELEASE_FAILED_ROLLED_BACK,
   * or RELEASE_FAILED_ROLLBACK_FAILED if the rollback itself fails.
   */
  async release(): Promise<Verdict> {
    const machineId = this.requireMachineId();
    if (this.checks.length === 0 || this.checks.some((c) => c.status === "fail")) {
      throw new Error("porta gate: release refused, checks are missing or failing");
    }
    const targetNet =
      this.policy.release.netName ??
      this.policy.release.route?.net ??
      this.lastMachineNets[0] ??
      this.netName;

    this.machine.move("RELEASING");
    this.releaseInfo = {
      attempted: true,
      egressApplied: false,
      routed: false,
      rolledBack: false,
    };

    try {
      await this.adapter.setEgress(machineId, targetNet, this.policy.release.egress);
      this.releaseInfo.egressApplied = true;
      if (this.policy.release.route) {
        await this.adapter.route(this.policy.release.route, machineId);
        this.releaseInfo.routed = true;
      }
      this.machine.move("RELEASED");
    } catch {
      if (!this.releaseInfo.egressApplied) {
        this.releaseInfo.rolledBack = true;
        this.machine.move("RELEASE_FAILED_ROLLED_BACK");
      } else {
        try {
          await this.adapter.setEgress(machineId, targetNet, "none");
          this.releaseInfo.rolledBack = true;
          this.machine.move("RELEASE_FAILED_ROLLED_BACK");
        } catch (rollbackError) {
          this.releaseInfo.rolledBack = false;
          this.releaseInfo.rollbackError = (rollbackError as Error).message;
          this.machine.move("RELEASE_FAILED_ROLLBACK_FAILED");
        }
      }
    }
    return this.verdict();
  }

  /** Full gate: check, fix and recheck when refused and fix is allowed, then release when clean. */
  async gate(options: { fix?: boolean; release?: boolean } = {}): Promise<Verdict> {
    await this.check();
    if (this.machine.state === "REFUSED" && options.fix) {
      await this.fix();
    }
    if (this.machine.state !== "REFUSED" && options.release) {
      return this.release();
    }
    return this.verdict();
  }

  verdict(): Verdict {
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
