import { spawn } from "node:child_process";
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
 * - No generation id in the SDK and no guest path found on virtax 0.1.23
 *   (boot_id is copied by forks), so requireGenerationChange stays false on
 *   0.1.23.
 * - Point objects expose no secret references, so the point-to-secret guard
 *   tracks dependencies itself.
 * - Secret usedBy included points and store deletion was refused while in use
 *   on virtax 0.1.23 (reported issue #2089 fixed as tested).
 * - Live setEgress, port and host switch-traffic onto a running fork, and
 *   machine.fs auto-install of /opt/porta/guest.js were proven on virtax
 *   0.1.23 (27 to 29 Dec 2026).
 * - EFI machines run nothing of virtax inside, so machine.exec and
 *   machine.fs refuse them. With the ssh option the checker and fixer run
 *   over SSH instead, and fresh secret files are written over SSH from
 *   operator supplied values, because the API never returns secret values.
 */

/** POSIX single-quote escaping for remote shell arguments. */
export function shellQuote(value: string): string {
  return `'${value.replace(/'/g, "'\\''")}'`;
}

export interface SshGuestOptions {
  host: string;
  port: number;
  user: string;
  keyPath: string;
  /** Public port id carrying SSH to the fork. Excluded from route checks. */
  routePortId?: string;
  /** Guest SSH port expected on routePortId. Defaults to 22. */
  guestPort?: number;
  /** Per-command SSH timeout in milliseconds. Defaults to 60000. */
  timeoutMs?: number;
  /** Fresh secret values by name, for writing secret files on EFI forks. */
  secretValues?: Record<string, string>;
}

export interface SdkAdapterOptions {
  guestScript?: string;
  bootTimeoutMs?: number;
  autoInstallGuest?: boolean;
  ssh?: SshGuestOptions;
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
  private readonly ssh?: SshGuestOptions;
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
      this.ssh = optionsOrGuestScript.ssh;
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
    // Real cluster proof 27 Dec 2026: virtax refuses a fork whose net devices
    // do not line up with the point (devices-do-not-line-up). Map every net
    // device from the point shape onto the quarantine network with egress off.
    const pointNets = point.shape.devices.filter((d) => d.kind === "net");
    const netNames = pointNets.length > 0 ? pointNets.map((d) => d.name) : [options.netName];
    const netDevices = netNames.map((name) =>
      this.client.machine.device.net({
        name,
        network: options.networkId as NetworkId,
        egress: false,
      }),
    );
    const waiting = { wait: true as const, signal: AbortSignal.timeout(this.bootTimeoutMs) };
    const arrival =
      point.kind === "oci"
        ? await this.client.machine.create(
            {
              name: options.name,
              from: await this.client.image.point(point),
              devices: netDevices,
            },
            waiting,
          )
        : await this.client.machine.create(
            {
              name: options.name,
              from: await this.client.image.point(point),
              devices: netDevices,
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
    const sshGuestPort = this.ssh?.guestPort ?? 22;
    return [
      ...ports
        .filter(
          (p) =>
            p.to?.machine === machineId &&
            !(this.ssh?.routePortId && p.id === this.ssh.routePortId && p.to?.port === sshGuestPort),
        )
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
      if (!this.ssh) {
        throw new Error(`cannot set environment on ${machine.kind} machine ${machineId} without ssh`);
      }
      if (env.length > 0) {
        throw new Error("env secrets on an efi fork need the app restart command to read fresh secret files");
      }
      const writeScript =
        'umask 077 && dir=$(dirname -- "$1") && case "$dir" in /*) ;; *) dir="./$dir" ;; esac && mkdir -p -- "$dir" && tmp=$(mktemp "$dir/.porta-secret.XXXXXX") && { cat > "$tmp" && chmod 400 -- "$tmp" && mv -f -- "$tmp" "$1" || { rm -f -- "$tmp"; exit 1; }; }';
      for (const item of files) {
        const value = this.ssh.secretValues?.[item.name];
        if (value === undefined) {
          throw new Error(`no operator supplied value for secret ${item.name} on efi fork`);
        }
        const ran = await this.sshRun(
          `sudo sh -c ${shellQuote(writeScript)} _ ${shellQuote(item.path)}`,
          value,
        );
        if (ran.code !== 0) {
          const detail = this.sanitizeStderr(new TextEncoder().encode(ran.stderr));
          throw new Error(
            detail
              ? `efi secret write failed for ${item.name} (exit ${ran.code}): ${detail}`
              : `efi secret write failed for ${item.name} (exit ${ran.code})`,
          );
        }
      }
      return;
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

  private sshArgs(command: string): string[] {
    const ssh = this.ssh!;
    if (ssh.user.startsWith("-") || ssh.host.startsWith("-")) {
      throw new Error("ssh user and host must not start with '-'");
    }
    return [
      "-i", ssh.keyPath,
      "-p", String(ssh.port),
      // fixGuest rotates the fork SSH host keys right before recheck reconnects.
      "-o", "StrictHostKeyChecking=no",
      "-o", "UserKnownHostsFile=/dev/null",
      "-o", "BatchMode=yes",
      "-o", "IdentitiesOnly=yes",
      "-o", "ConnectTimeout=10",
      "--",
      `${ssh.user}@${ssh.host}`,
      command,
    ];
  }

  private sshRun(command: string, input = ""): Promise<{ stdout: string; stderr: string; code: number }> {
    const timeoutMs = this.ssh?.timeoutMs ?? 60_000;
    return new Promise((resolve, reject) => {
      let args: string[];
      try {
        args = this.sshArgs(command);
      } catch (error) {
        reject(error);
        return;
      }
      const child = spawn("ssh", args, { stdio: ["pipe", "pipe", "pipe"] });
      let stdout = "";
      let stderr = "";
      let timedOut = false;
      let settled = false;
      const timer = setTimeout(() => {
        timedOut = true;
        child.kill("SIGKILL");
      }, timeoutMs);
      const finish = (fn: () => void) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        fn();
      };
      child.stdout.on("data", (d) => (stdout += d));
      child.stderr.on("data", (d) => (stderr += d));
      // Early ssh exit closes stdin before input finishes; prevent unhandled EPIPE crashes.
      child.stdin.on("error", () => {});
      child.on("error", (error) => finish(() => reject(error)));
      child.on("close", (code) =>
        finish(() => {
          if (timedOut) {
            reject(new Error(`ssh command timed out after ${timeoutMs}ms`));
          } else {
            resolve({ stdout, stderr, code: code ?? 1 });
          }
        }),
      );
      child.stdin.end(input);
    });
  }

  private async ensureGuestInstalledSsh(machineId: string): Promise<void> {
    if (!this.autoInstallGuest || this.installedMachines.has(machineId)) return;
    const dir = dirname(this.guestScript);
    const probe = await this.sshRun(
      `sudo sh -c ${shellQuote('if [ -f "$1" ]; then echo present; else echo missing; fi')} _ ${shellQuote(this.guestScript)}`,
    );
    if (probe.code !== 0) {
      const detail = this.sanitizeStderr(new TextEncoder().encode(probe.stderr));
      throw new Error(
        detail
          ? `ssh guest check failed (exit ${probe.code}): ${detail}`
          : `ssh guest check failed (exit ${probe.code})`,
      );
    }
    if (!probe.stdout.includes("present")) {
      const localDir = dirname(fileURLToPath(import.meta.url));
      // Write guest.js last so an interrupted install never leaves a false marker.
      const files: [string, string][] = [
        ["package.json", '{"type":"module"}\n'],
        ...(["hmac.js", "checker.js", "guest.js"] as const).map(
          (file) => [file, readFileSync(join(localDir, file), "utf8")] as [string, string],
        ),
      ];
      const installScript = 'mkdir -p -- "$1" && cat > "$2" && chmod 644 -- "$2"';
      for (const [file, content] of files) {
        const ran = await this.sshRun(
          `sudo sh -c ${shellQuote(installScript)} _ ${shellQuote(dir)} ${shellQuote(join(dir, file))}`,
          content,
        );
        if (ran.code !== 0) {
          const detail = this.sanitizeStderr(new TextEncoder().encode(ran.stderr));
          throw new Error(
            detail
              ? `ssh guest install failed for ${file} (exit ${ran.code}): ${detail}`
              : `ssh guest install failed for ${file} (exit ${ran.code})`,
          );
        }
      }
    }
    this.installedMachines.add(machineId);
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
      // Write guest.js last so an interrupted install never leaves a false marker.
      for (const file of ["hmac.js", "checker.js", "guest.js"]) {
        const content = readFileSync(join(localDir, file));
        await this.client.machine.fs.write(id, join(dir, file), content, { mode: 0o644 });
      }
    }
    this.installedMachines.add(machineId);
  }

  private sanitizeStderr(raw: Uint8Array): string {
    const text = new TextDecoder().decode(raw);
    const lines = text
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean);
    const last = lines.pop() ?? "";
    const cleaned = last.replace(/[\x00-\x1f\x7f]+/g, " ").trim();
    return cleaned.length > 160 ? `${cleaned.slice(0, 157)}...` : cleaned;
  }

  private async execGuest<T>(machineId: string, mode: "check" | "fix", input: unknown): Promise<T> {
    const machine = await this.client.machine.get(machineId as MachineId);
    if (machine.kind !== "oci") {
      if (!this.ssh) {
        throw new Error(`nothing of virtax runs inside an ${machine.kind} machine, ssh option required`);
      }
      await this.ensureGuestInstalledSsh(machineId);
      const ran = await this.sshRun(`sudo node ${shellQuote(this.guestScript)} ${mode}`, JSON.stringify(input));
      if (ran.code !== 0) {
        const detail = this.sanitizeStderr(new TextEncoder().encode(ran.stderr));
        throw new Error(detail ? `guest ${mode} exited ${ran.code}: ${detail}` : `guest ${mode} exited ${ran.code}`);
      }
      return JSON.parse(ran.stdout) as T;
    }
    await this.ensureGuestInstalled(machineId);
    const ran = await this.client.machine.exec(
      machineId as MachineId,
      ["node", this.guestScript, mode],
      { input: JSON.stringify(input), timeout: 30 },
    );
    if (ran.code !== 0) {
      const detail = this.sanitizeStderr(ran.errors);
      throw new Error(detail ? `guest ${mode} exited ${ran.code}: ${detail}` : `guest ${mode} exited ${ran.code}`);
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
