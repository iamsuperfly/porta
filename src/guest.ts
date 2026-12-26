import { createHash, randomUUID } from "node:crypto";
import {
  existsSync,
  readFileSync,
  readdirSync,
  readlinkSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { execFileSync } from "node:child_process";
import { runChecker, type CheckerInput, type GuestSnapshot } from "./checker.js";

/**
 * Guest-side gathering and fixing, run inside the fork through virtax exec.
 * This file is the entry the controller invokes as:
 *   node /opt/porta/guest.js check   (input JSON on stdin, output JSON on stdout)
 *   node /opt/porta/guest.js fix     (input JSON on stdin, output JSON on stdout)
 * Deploying it into the guest image is an operator step, see README gaps.
 * Inputs ride stdin only, never argv or env.
 */

function readText(path: string): string | null {
  try {
    return readFileSync(path, "utf8");
  } catch {
    return null;
  }
}

function sshFingerprint(pubKeyPath: string): string | null {
  const text = readText(pubKeyPath);
  if (!text) return null;
  const parts = text.trim().split(/\s+/);
  if (parts.length < 2) return null;
  const blob = Buffer.from(parts[1]!, "base64");
  const digest = createHash("sha256").update(blob).digest("base64").replace(/=+$/, "");
  return `SHA256:${digest}`;
}

function bootTimeMs(): number {
  const stat = readText("/proc/stat") ?? "";
  const match = stat.match(/^btime\s+(\d+)$/m);
  return match ? Number(match[1]) * 1000 : 0;
}

function processStartMs(pid: number): number | null {
  const stat = readText(`/proc/${pid}/stat`);
  if (!stat) return null;
  // Field 22 is starttime in clock ticks since boot. Comm may hold spaces, parse after last paren.
  const afterComm = stat.slice(stat.lastIndexOf(")") + 2).split(" ");
  const startTicks = Number(afterComm[19]);
  if (!Number.isFinite(startTicks)) return null;
  const ticksPerSecond = 100;
  return bootTimeMs() + (startTicks / ticksPerSecond) * 1000;
}

function findPid(input: CheckerInput): number | null {
  if (input.pidFile) {
    const text = readText(input.pidFile);
    const pid = text ? Number(text.trim()) : NaN;
    if (Number.isInteger(pid) && existsSync(`/proc/${pid}`)) return pid;
  }
  if (input.processMatch) {
    for (const entry of readdirSync("/proc")) {
      if (!/^\d+$/.test(entry)) continue;
      const cmdline = readText(`/proc/${entry}/cmdline`);
      if (cmdline && cmdline.replace(/\0/g, " ").includes(input.processMatch)) {
        return Number(entry);
      }
    }
  }
  return null;
}

function processEnv(pid: number): Record<string, string> {
  const raw = readText(`/proc/${pid}/environ`);
  const env: Record<string, string> = {};
  if (!raw) return env;
  for (const pair of raw.split("\0")) {
    const eq = pair.indexOf("=");
    if (eq > 0) env[pair.slice(0, eq)] = pair.slice(eq + 1);
  }
  return env;
}

function openRevoked(revokedPaths: string[]): { pid: number; path: string }[] {
  const out: { pid: number; path: string }[] = [];
  for (const entry of readdirSync("/proc")) {
    if (!/^\d+$/.test(entry)) continue;
    let fds: string[] = [];
    try {
      fds = readdirSync(`/proc/${entry}/fd`);
    } catch {
      continue;
    }
    for (const fd of fds) {
      let target = "";
      try {
        target = readlinkSync(`/proc/${entry}/fd/${fd}`);
      } catch {
        continue;
      }
      const clean = target.replace(/ \(deleted\)$/, "");
      if (revokedPaths.includes(clean)) out.push({ pid: Number(entry), path: clean });
    }
  }
  return out;
}

export function gatherGuest(input: CheckerInput): GuestSnapshot {
  const pid = findPid(input);
  const secretFiles: Record<string, string | null> = {};
  for (const target of input.secrets) {
    if (target.kind === "file" && target.path) {
      const content = readText(target.path);
      secretFiles[target.path] = content === null ? null : content.replace(/\n$/, "");
    }
  }
  return {
    machineId: readText(input.machineIdPath),
    sshHostKeyFingerprints: input.sshHostKeyPaths
      .map(sshFingerprint)
      .filter((f): f is string => f !== null),
    appId: input.appIdPath ? readText(input.appIdPath) : null,
    generationId: readText(input.generationIdPath)?.trim() ?? null,
    process: pid ? { pid, startTimeMs: processStartMs(pid) ?? 0 } : null,
    processEnv: pid ? processEnv(pid) : {},
    secretFiles,
    revokedPresent: input.revokedPaths.filter((p) => existsSync(p)),
    openRevoked: openRevoked(input.revokedPaths),
  };
}

export interface FixInput {
  machineIdPath: string;
  sshHostKeyPaths: string[];
  appIdPath?: string;
  revokedPaths: string[];
  restartCommand?: string;
}

export interface FixOutput {
  actions: string[];
  failures: string[];
}

export function fixGuest(input: FixInput): FixOutput {
  const actions: string[] = [];
  const failures: string[] = [];
  try {
    writeFileSync(input.machineIdPath, randomUUID().replace(/-/g, "") + "\n");
    actions.push("renewed machine-id");
  } catch (error) {
    failures.push(`machine-id renewal failed: ${(error as Error).message}`);
  }
  try {
    for (const pub of input.sshHostKeyPaths) {
      rmSync(pub, { force: true });
      rmSync(pub.replace(/\.pub$/, ""), { force: true });
    }
    execFileSync("ssh-keygen", ["-A"], { stdio: "ignore" });
    actions.push("renewed ssh host keys");
  } catch (error) {
    failures.push(`ssh host key renewal failed: ${(error as Error).message}`);
  }
  if (input.appIdPath) {
    try {
      writeFileSync(input.appIdPath, randomUUID() + "\n");
      actions.push("renewed app id");
    } catch (error) {
      failures.push(`app id renewal failed: ${(error as Error).message}`);
    }
  }
  for (const path of input.revokedPaths) {
    try {
      rmSync(path, { force: true });
      if (existsSync(path)) {
        failures.push(`revoked file still present after removal: ${path}`);
      } else {
        actions.push(`removed revoked file ${path}`);
      }
    } catch (error) {
      failures.push(`revoked file removal failed for ${path}: ${(error as Error).message}`);
    }
  }
  if (input.restartCommand) {
    try {
      execFileSync("/bin/sh", ["-c", input.restartCommand], { stdio: "ignore" });
      actions.push("restarted app process");
    } catch (error) {
      failures.push(`app restart failed: ${(error as Error).message}`);
    }
  }
  return { actions, failures };
}

async function readStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) chunks.push(chunk as Buffer);
  return Buffer.concat(chunks).toString("utf8");
}

const mode = process.argv[2];
if (mode === "check" || mode === "fix") {
  const input = JSON.parse(await readStdin());
  const output =
    mode === "check" ? runChecker(input as CheckerInput, gatherGuest(input as CheckerInput)) : fixGuest(input as FixInput);
  process.stdout.write(JSON.stringify(output) + "\n");
}
