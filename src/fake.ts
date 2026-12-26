import { randomUUID } from "node:crypto";
import type { VirtaxAdapter } from "./adapter.js";
import { runChecker, type CheckerInput, type CheckerOutput, type GuestSnapshot } from "./checker.js";
import type { FixInput, FixOutput } from "./guest.js";
import type { EgressPolicy, MachineView, RouteTarget, RouteView, SecretMeta } from "./types.js";

interface FakeMachine {
  view: MachineView;
  guest: GuestSnapshot;
  checkerAlive: boolean;
  /** When true, execFix cannot remove revoked files, the issue #2090 shape. */
  revokedStuck: boolean;
  routeFailure: boolean;
}

interface FakeSecret {
  value: string;
  lastSet: string;
}

/**
 * Fake virtax control plane for tests and the judge demo. It reproduces the
 * documented fork behaviour Porta gates against: identity copied from the
 * point, egress resets open on a raw fork, secret stores deletable while a
 * point still references them, revoked files staying readable.
 *
 * The checker logic that runs here is the real runChecker over a guest
 * snapshot, so HMAC proofs, replay, and digest checks are exercised for real.
 */
export class FakeControlPlane implements VirtaxAdapter {
  machines = new Map<string, FakeMachine>();
  stores = new Map<string, Map<string, FakeSecret>>();
  routes: RouteView[] = [];
  private counter = 0;

  /** Seed a secret store. Values live only in the fake, like the real cluster. */
  seedStore(storeId: string, secrets: Record<string, string>): void {
    const store = new Map<string, FakeSecret>();
    for (const [name, value] of Object.entries(secrets)) {
      store.set(name, { value, lastSet: new Date().toISOString() });
    }
    this.stores.set(storeId, store);
  }

  rotateSecret(storeId: string, name: string, value: string): void {
    const store = this.stores.get(storeId);
    if (!store) throw new Error(`no store ${storeId}`);
    store.set(name, { value, lastSet: new Date(Date.now() + 1000).toISOString() });
  }

  /** Issue #2089 shape: deletion succeeds even while points reference the store. */
  deleteStore(storeId: string): void {
    this.stores.delete(storeId);
  }

  /** A parent machine plus the guest state its point will copy into forks. */
  seedParent(guest: Partial<GuestSnapshot>): string {
    const id = `mch_parent${++this.counter}`;
    this.machines.set(id, {
      view: { id, name: "parent", phase: "running", nets: [{ name: "main", networkId: "net_parent", egress: "all" }] },
      guest: this.guestFrom(guest),
      checkerAlive: true,
      revokedStuck: false,
      routeFailure: false,
    });
    return id;
  }

  private guestFrom(partial: Partial<GuestSnapshot>): GuestSnapshot {
    return {
      machineId: partial.machineId ?? "parent-machine-id",
      sshHostKeyFingerprints: partial.sshHostKeyFingerprints ?? ["SHA256:parenthostkey"],
      appId: partial.appId ?? "parent-app-id",
      generationId: partial.generationId ?? "gen-parent",
      process: partial.process ?? { pid: 100, startTimeMs: Date.now() - 60_000 },
      processEnv: partial.processEnv ?? {},
      secretFiles: partial.secretFiles ?? {},
      revokedPresent: partial.revokedPresent ?? [],
      openRevoked: partial.openRevoked ?? [],
    };
  }

  private forkGuest(parentId: string): GuestSnapshot {
    const parent = this.machines.get(parentId);
    if (!parent) throw new Error(`no parent machine ${parentId} for point`);
    // Fork copies identity, env, secret files, and process state from the point.
    return structuredClone(parent.guest);
  }

  async createQuarantineNetwork(name: string): Promise<{ id: string }> {
    return { id: `net_${name}_${++this.counter}` };
  }

  async forkQuarantined(options: {
    pointId: string;
    name: string;
    networkId: string;
    netName: string;
  }): Promise<MachineView> {
    const parentId = options.pointId.replace(/^pnt_/, "mch_");
    const id = `mch_fork${++this.counter}`;
    const guest = this.forkGuest(parentId);
    guest.generationId = `gen-${randomUUID()}`;
    const view: MachineView = {
      id,
      name: options.name,
      phase: "running",
      nets: [{ name: options.netName, networkId: options.networkId, egress: "none" }],
    };
    this.machines.set(id, { view, guest, checkerAlive: true, revokedStuck: false, routeFailure: false });
    return structuredClone(view);
  }

  /** Raw virtax fork with default settings: egress resets open, identity copied. For adopt-and-inspect. */
  rawFork(pointId: string, name: string): MachineView {
    const parentId = pointId.replace(/^pnt_/, "mch_");
    const id = `mch_raw${++this.counter}`;
    const guest = this.forkGuest(parentId);
    guest.generationId = `gen-${randomUUID()}`;
    const view: MachineView = {
      id,
      name,
      phase: "running",
      nets: [{ name: "main", networkId: "net_shared", egress: "all" }],
    };
    this.machines.set(id, { view, guest, checkerAlive: true, revokedStuck: false, routeFailure: false });
    return structuredClone(view);
  }

  async getMachine(machineId: string): Promise<MachineView> {
    const machine = this.machines.get(machineId);
    if (!machine) throw new Error(`no machine ${machineId}`);
    return structuredClone(machine.view);
  }

  async setEgress(machineId: string, netName: string, egress: EgressPolicy): Promise<void> {
    const machine = this.machines.get(machineId);
    if (!machine) throw new Error(`no machine ${machineId}`);
    const net = machine.view.nets.find((n) => n.name === netName);
    if (!net) throw new Error(`no net ${netName} on ${machineId}`);
    net.egress = egress;
  }

  async listRoutes(machineId: string): Promise<RouteView[]> {
    return this.routes.filter((r) => r.machineId === machineId).map((r) => ({ ...r }));
  }

  async route(target: RouteTarget, machineId: string): Promise<void> {
    const machine = this.machines.get(machineId);
    if (machine?.routeFailure) throw new Error("route failed: port allocation refused");
    this.routes = this.routes.filter((r) => r.id !== target.id);
    this.routes.push({ type: target.type, id: target.id, machineId, port: target.port });
  }

  async secretMeta(storeId: string, name: string): Promise<SecretMeta> {
    const store = this.stores.get(storeId);
    if (!store) return { exists: false, storeExists: false, usedBy: [] };
    const secret = store.get(name);
    if (!secret) return { exists: false, storeExists: true, usedBy: [] };
    return { exists: true, storeExists: true, lastSet: secret.lastSet, usedBy: [] };
  }

  async applySecrets(
    machineId: string,
    env: { name: string; storeId: string }[],
    files: { path: string; storeId: string; name: string }[],
  ): Promise<void> {
    const machine = this.machines.get(machineId);
    if (!machine) throw new Error(`no machine ${machineId}`);
    // Fresh references land in the machine environment. The running process
    // still holds its copied environment until restart, which is exactly why
    // Porta rechecks the live process after fixing.
    for (const item of env) {
      const secret = this.stores.get(item.storeId)?.get(item.name);
      if (secret) machine.guest.processEnv[item.name] = secret.value;
    }
    for (const item of files) {
      const secret = this.stores.get(item.storeId)?.get(item.name);
      if (secret) machine.guest.secretFiles[item.path] = secret.value;
    }
  }

  async execChecker(machineId: string, input: CheckerInput): Promise<CheckerOutput> {
    const machine = this.machines.get(machineId);
    if (!machine) throw new Error(`no machine ${machineId}`);
    if (!machine.checkerAlive) throw new Error("exec timed out: guest checker gave no answer");
    return runChecker(input, machine.guest);
  }

  async execFix(machineId: string, input: FixInput): Promise<FixOutput> {
    const machine = this.machines.get(machineId);
    if (!machine) throw new Error(`no machine ${machineId}`);
    const actions: string[] = [];
    const failures: string[] = [];
    machine.guest.machineId = randomUUID().replace(/-/g, "");
    actions.push("renewed machine-id");
    machine.guest.sshHostKeyFingerprints = [`SHA256:${randomUUID()}`];
    actions.push("renewed ssh host keys");
    if (input.appIdPath) {
      machine.guest.appId = randomUUID();
      actions.push("renewed app id");
    }
    for (const path of input.revokedPaths) {
      if (machine.revokedStuck) {
        failures.push(`revoked file still present after removal: ${path}`);
      } else {
        machine.guest.revokedPresent = machine.guest.revokedPresent.filter((p) => p !== path);
        machine.guest.openRevoked = machine.guest.openRevoked.filter((o) => o.path !== path);
        actions.push(`removed revoked file ${path}`);
      }
    }
    if (input.restartCommand) {
      machine.guest.process = { pid: (machine.guest.process?.pid ?? 100) + 1, startTimeMs: Date.now() + 5 };
      actions.push("restarted app process");
    }
    return { actions, failures };
  }

  /** Test controls. */
  killChecker(machineId: string): void {
    this.machines.get(machineId)!.checkerAlive = false;
  }
  stickRevoked(machineId: string): void {
    this.machines.get(machineId)!.revokedStuck = true;
  }
  failRoutes(machineId: string): void {
    this.machines.get(machineId)!.routeFailure = true;
  }
  guest(machineId: string): GuestSnapshot {
    return this.machines.get(machineId)!.guest;
  }
}
