import { createHash } from "node:crypto";
import { proofFor } from "./hmac.js";

/**
 * Inside checker contract.
 *
 * Inputs arrive over stdin only, never CLI flags or env vars, because
 * command-line arguments are visible in /proc/<pid>/cmdline to other
 * processes inside the guest. The input carries policySalt and a fresh
 * runNonce per secret target, never expectedDigest.
 *
 * Output is one JSON object on stdout: identity fingerprints, generation id,
 * live process facts, HMAC proofs, revoked file findings. No secret values,
 * no raw hashes of secrets.
 */

export interface CheckerSecretTarget {
  name: string;
  kind: "env" | "file";
  path?: string;
  policySalt: string;
}

export interface CheckerInput {
  runNonce: string;
  machineIdPath: string;
  sshHostKeyPaths: string[];
  generationIdPath: string;
  appIdPath?: string;
  pidFile?: string;
  processMatch?: string;
  secrets: CheckerSecretTarget[];
  revokedPaths: string[];
}

/** Facts gathered inside the guest. The real guest script reads fs and proc, the fake builds this directly. */
export interface GuestSnapshot {
  machineId: string | null;
  sshHostKeyFingerprints: string[];
  appId: string | null;
  generationId: string | null;
  process: { pid: number; startTimeMs: number } | null;
  /** Live app process environment. Values stay inside the guest, only proofs leave. */
  processEnv: Record<string, string>;
  /** Secret file contents by path. Values stay inside the guest, only proofs leave. */
  secretFiles: Record<string, string | null>;
  revokedPresent: string[];
  openRevoked: { pid: number; path: string }[];
}

export interface CheckerOutput {
  machineIdHash: string | null;
  sshHostKeyFingerprints: string[];
  appIdHash: string | null;
  generationId: string | null;
  process: { pid: number; startTimeMs: number } | null;
  /** Proof hex per secret name, null when the live value is missing. */
  proofs: Record<string, string | null>;
  revokedPresent: string[];
  openRevoked: { pid: number; path: string }[];
}

function sha256Hex(value: string): string {
  return createHash("sha256").update(value).digest("hex");
}

export function runChecker(input: CheckerInput, guest: GuestSnapshot): CheckerOutput {
  const proofs: Record<string, string | null> = {};
  for (const target of input.secrets) {
    const live =
      target.kind === "env"
        ? guest.processEnv[target.name]
        : target.path
          ? guest.secretFiles[target.path]
          : null;
    proofs[target.name] =
      live === undefined || live === null
        ? null
        : proofFor(target.policySalt, input.runNonce, live);
  }
  return {
    machineIdHash: guest.machineId ? sha256Hex(guest.machineId.trim()) : null,
    sshHostKeyFingerprints: guest.sshHostKeyFingerprints,
    appIdHash: guest.appId ? sha256Hex(guest.appId.trim()) : null,
    generationId: guest.generationId,
    process: guest.process,
    proofs,
    revokedPresent: guest.revokedPresent,
    openRevoked: guest.openRevoked,
  };
}
