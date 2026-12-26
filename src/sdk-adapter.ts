import type { Client, Egress, HostId, MachineId, NetworkId, PointId, PortId, StoreId } from "virtax";
import type { VirtaxAdapter } from "./adapter.js";
import type { CheckerInput, CheckerOutput } from "./checker.js";
import type { FixInput, FixOutput } from "./guest.js";
import type { EgressPolicy, MachineView, RouteTarget, RouteView, SecretMeta } from "./types.js";

/**
 * Real virtax adapter over the TypeScript SDK (npm package virtax).
 * Method mapping, from sdk/typescript/src in boxd-sh/virtax:
 * - network.create (network.ts), machine.create + image.point (machine.ts, image.ts)
 * - machine.get, machine.setEgress, machine.exec with input on stdin (machine.ts)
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
 * - machine.setEnvironment replaces the whole environment, so policy must
 *   list every env secret and secret file the app needs.
 * - The guest checker script must be present at /opt/porta/guest.js in the
 *   guest image. Porta does not install it yet.
 * - Egress mutability on a live machine and switch-traffic onto a running
 *   fork are SDK calls, but unproven on a real cluster by us.
 */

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
  constructor(
    private readonly client: Client,
    private readonly guestScript = "/opt/porta/guest.js",
  ) {}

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
    const resume =
      point.kind === "oci"
        ? await this.client.image.point(point)
        : await this.client.image.point(point);
    const machine = await this.client.machine.create({
      name: options.name,
      from: resume,
      devices: [
        this.client.machine.device.net({
          name: options.netName,
          network: options.networkId as NetworkId,
          egress: false,
        }),
      ],
    } as never);
    await this.client.machine.until(machine.id, "running");
    return this.getMachine(machine.id);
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
          networkId: d.kind === "net" ? d.network : "",
          egress: d.kind === "net" ? fromSdkEgress(d.egress) : ("none" as EgressPolicy),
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
    } catch {
      return { exists: false, storeExists: false, usedBy: [] };
    }
    try {
      const secret = await this.client.secret.get({ store: storeId as StoreId, name });
      return {
        exists: true,
        storeExists: true,
        lastSet: secret.set?.toISOString(),
        usedBy: [...secret.usedBy],
      };
    } catch {
      return { exists: false, storeExists: true, usedBy: [] };
    }
  }

  async applySecrets(
    machineId: string,
    env: { name: string; storeId: string }[],
    files: { path: string; storeId: string; name: string }[],
  ): Promise<void> {
    await this.client.machine.setEnvironment(machineId as MachineId, {
      env: Object.fromEntries(
        env.map((item) => [item.name, { store: item.storeId as StoreId, name: item.name }]),
      ),
      files: files.map((item) => ({
        path: item.path,
        secret: { store: item.storeId as StoreId, name: item.name },
      })),
    });
  }

  private async execGuest<T>(machineId: string, mode: "check" | "fix", input: unknown): Promise<T> {
    const ran = await this.client.machine.exec(
      machineId as MachineId,
      ["node", this.guestScript, mode],
      { input: JSON.stringify(input), timeout: 30 },
    );
    if (ran.code !== 0) {
      throw new Error(`guest ${mode} exited ${ran.code}`);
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
