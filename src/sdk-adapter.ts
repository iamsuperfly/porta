import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  failed,
  type Client,
  type Egress,
  type HostId,
  type MachineId,
  type NetworkId,
  type PointId,
  type PortId,
  type SecretRef,
  type StoreId,
} from "virtax";
import type { VirtaxAdapter } from "./adapter.js";
import type { CheckerInput, CheckerOutput } from "./checker.js";
import type { FixInput, FixOutput } from "./guest.js";
import type { EgressPolicy, MachineView, RouteTarget, RouteView, SecretMeta } from "./types.js";

/**
 * Real virtax adapter over the TypeScript SDK (npm package virtax).
 * Method mapping, from sdk/typescript/src in boxd-sh/virtax:
 * - network.create (network.ts), machine.create + image.point (machine.ts, image.ts)
 * - machine.get, machine.setEgress, machine.exec with input on stdin (machine.ts)
 * - machine.fs.exists, machine.fs.mkdir, machine.fs.write (fs.ts)
 * - port.list, port.point, host.list, host.point (ingress.ts)
 * - secret.get, secret.getStore (secret.ts), machine.setEnvironment (machine.ts)
 *
 * Known gaps, plainly:
 * - The SDK exposes no generation id. The checker reads a guest path from
 *   policy instead, unverified until real cluster proof.
 * - Point objects expose no secret references, so the point-to-secret guard
 *   tracks dependencies itself.
 * - Secret usedBy lists machines, certificates, issuers, and registry
 *   credentials, not points. That is reported issue #2089.
 * - Egress mutability on a live machine, switch-traffic onto a running fork,
 *   and auto-installing /opt/porta/guest.js are SDK calls, unproven on a real
 *   cluster until proof runs.
 */

export interface SdkAdapterOptions {
  guestScript?: string;
  bootTimeoutMs?: number;
  autoInstallGuest?: boolean;
}

function toSdkEgress(egress: EgressPolicy): Egress {
  if (egress === "none") return false;
  if (egress === "all") return true;
  return egress.map((rule) => ({ ...rule }));
}

function fromSdkEgress(egress: Egress): EgressPolicy {
  if (egress === false) return "none";
  if (egress === true) return "all";
  return egress.map((rule) => ({ ...rule }));
}

export class SdkAdapter implements VirtaxAdapter {
  private readonly guestScript: string;
  private readonly bootTimeoutMs: number;
  private readonly autoInstallGuest: boolean;
  private readonly installedMachines = new Set<string>();

  constructor(
    private readonly client: Client,
    optionsOrGuestScript: string | SdkAdapterOptions = {},
  ) {
    if (typeof optionsOrGuestScript === "string") {
      this.guestScript = optionsOrGuestScript;
      this.bootTimeoutMs = 120_000;
      this.autoInstallGuest = true;
    } else {
      this.guestScript = optionsOrGuestScript.guestScript ?? "/opt/porta/guest.js";
      this.bootTimeoutMs = optionsOrGuestScript.bootTimeoutMs ?? 120_000;
      this.autoInstallGuest = optionsOrGuestScript.autoInstallGuest ?? true;
    }
  }

  async createQuarantineNetwork(name: string): Promise<{ id: string }> {
    const network = await this.client.network.create({ name });
    return { id: network.id };
  }

  async forkQuarantined(options: {
    pointId: string;
    name: string;
    networkId: string;
    netName: string;
  }): Promise<MachineView> {
    const point = await this.client.point.get(options.pointId as PointId);
    // Real cluster proof 27 Dec 2026: virtax refuses a fork whose net name
    // does not line up with the point (devices-do-not-line-up). The point
    // shape carries the net name the parent used, use that, not a guess.
    const pointNet = point.shape.devices.find((d) => d.kind === "net");
    const netDevice = this.client.machine.device.net({
      name: pointNet?.name ?? options.netName,
      network: options.networkId as NetworkId,
      egress: false,
    });
    const waiting = { wait: true as const, signal: AbortSignal.timeout(this.bootTimeoutMs) };
    const arrival =
      point.kind === "oci"
        ? await this.client.machine.create(
            {
              name: options.name,
              from: await this.client.image.point(point),
              devices: [netDevice],
            },
            waiting,
          )
        : await this.client.machine.create(
            {
              name: options.name,
              from: await this.client.image.point(point),
              devices: [netDevice],
            },
            waiting,
          );
    if ("calledOff" in arrival) {
      throw new Error(`fork start called off (${arrival.doing}): ${arrival.why}`);
    }
    if ("overtaken" in arrival) {
      throw new Error(`fork start overtaken for machine ${arrival.overtaken.id}`);
    }
    return this.getMachine(arrival.arrived.id);
  }

  async getMachine(machineId: string): Promise<MachineView> {
    const machine = await this.client.machine.get(machineId as MachineId);
    return {
      id: machine.id,
      name: machine.name ?? machine.id,
      phase: machine.phase,
      nets: machine.devices
        .filter((d) => d.kind === "net")
        .map((d) => ({
          name: d.name,
          networkId: d.network,
          egress: fromSdkEgress(d.egress),
        })),
    };
  }

  async setEgress(machineId: string, netName: string, egress: EgressPolicy): Promise<void> {
    await this.client.machine.setEgress(machineId as MachineId, netName, toSdkEgress(egress));
  }

  async listRoutes(machineId: string): Promise<RouteView[]> {
    const [ports, hosts] = await Promise.all([
      this.client.port.list({ machine: machineId as MachineId }),
      this.client.host.list({ machine: machineId as MachineId }),
    ]);
    return [
      ...ports
        .filter((p) => p.to?.machine === machineId)
        .map((p) => ({ type: "port" as const, id: p.id, machineId, port: p.to!.port })),
      ...hosts
        .filter((h) => h.to?.machine === machineId)
        .map((h) => ({ type: "host" as const, id: h.id, machineId, port: h.to!.port })),
    ];
  }

  async route(target: RouteTarget, machineId: string): Promise<void> {
    if (target.type === "port") {
      await this.client.port.point(target.id as PortId, {
        machine: machineId as MachineId,
        net: target.net,
        port: target.port,
      });
    } else {
      await this.client.host.point(target.id as HostId, {
        machine: machineId as MachineId,
        port: target.port,
      });
    }
  }

  async secretMeta(storeId: string, name: string): Promise<SecretMeta> {
    try {
      await this.client.secret.getStore(storeId as StoreId);
    } catch (error) {
      if (failed(error, "missing")) {
        return { exists: false, storeExists: false, usedBy: [] };
      }
      throw error;
    }
    try {
      const secret = await this.client.secret.get({ store: storeId as StoreId, name });
      return {
        exists: true,
        storeExists: true,
        lastSet: secret.set?.toISOString(),
        usedBy: [...secret.usedBy],
      };
    } catch (error) {
      if (failed(error, "missing")) {
        return { exists: false, storeExists: true, usedBy: [] };
      }
      throw error;
    }
  }

  async applySecrets(
    machineId: string,
    env: { name: string; storeId: string }[],
    files: { path: string; storeId: string; name: string }[],
  ): Promise<void> {
    const machine = await this.client.machine.get(machineId as MachineId);
    if (machine.kind !== "oci") {
      throw new Error(`cannot set environment on ${machine.kind} machine ${machineId}`);
    }
    const mergedEnv: Record<string, string | SecretRef> = {};
    for (const [key, value] of Object.entries(machine.env)) {
      if (typeof value === "string") mergedEnv[key] = value;
    }
    for (const item of env) {
      mergedEnv[item.name] = { store: item.storeId as StoreId, name: item.name };
    }
    await this.client.machine.setEnvironment(machineId as MachineId, {
      env: mergedEnv,
      files: files.map((item) => ({
        path: item.path,
        secret: { store: item.storeId as StoreId, name: item.name },
      })),
    });
  }

  private async ensureGuestInstalled(machineId: string): Promise<void> {
    if (!this.autoInstallGuest || this.installedMachines.has(machineId)) return;
    const id = machineId as MachineId;
    const present = await this.client.machine.fs.exists(id, this.guestScript);
    if (!present) {
      const dir = dirname(this.guestScript);
      try {
        await this.client.machine.fs.mkdir(id, dir, { mode: 0o755 });
      } catch (error) {
        if (!failed(error, "conflict") || error.failure.code !== "exists") throw error;
      }
      const localDir = dirname(fileURLToPath(import.meta.url));
      await this.client.machine.fs.write(id, join(dir, "package.json"), '{"type":"module"}\n', {
        mode: 0o644,
      });
      for (const file of ["guest.js", "checker.js", "hmac.js"]) {
        const content = readFileSync(join(localDir, file));
        await this.client.machine.fs.write(id, join(dir, file), content, { mode: 0o644 });
      }
    }
    this.installedMachines.add(machineId);
  }

  private async execGuest<T>(machineId: string, mode: "check" | "fix", input: unknown): Promise<T> {
    await this.ensureGuestInstalled(machineId);
    const ran = await this.client.machine.exec(
      machineId as MachineId,
      ["node", this.guestScript, mode],
      { input: JSON.stringify(input), timeout: 30 },
    );
    if (ran.code !== 0) {
      throw new Error(`guest ${mode} exited ${ran.code}: ${new TextDecoder().decode(ran.errors).trim().split("\n").pop() ?? ""}`);
    }
    return JSON.parse(new TextDecoder().decode(ran.output)) as T;
  }

  execChecker(machineId: string, input: CheckerInput): Promise<CheckerOutput> {
    return this.execGuest(machineId, "check", input);
  }

  execFix(machineId: string, input: FixInput): Promise<FixOutput> {
    return this.execGuest(machineId, "fix", input);
  }
}
