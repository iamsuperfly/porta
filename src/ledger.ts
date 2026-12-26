import { readFileSync, writeFileSync, existsSync } from "node:fs";
import type { Fingerprint } from "./types.js";

export interface LedgerEntry {
  machineId: string;
  role: "parent" | "fork";
  fingerprint: Fingerprint;
  recordedAt: string;
}

/**
 * Fingerprint ledger: parent and sibling identities the controller has seen.
 * A fork cannot see its siblings, so uniqueness is a controller check.
 * Stores hashes and public key fingerprints only, never secrets.
 */
export class Ledger {
  entries: LedgerEntry[] = [];

  constructor(private readonly path?: string) {
    if (path && existsSync(path)) {
      const raw = JSON.parse(readFileSync(path, "utf8")) as { entries: LedgerEntry[] };
      this.entries = raw.entries ?? [];
    }
  }

  record(entry: Omit<LedgerEntry, "recordedAt">): void {
    this.entries = this.entries.filter((e) => e.machineId !== entry.machineId);
    this.entries.push({ ...entry, recordedAt: new Date().toISOString() });
    this.save();
  }

  /** Entries other than this machine whose identity collides with the given fingerprint. */
  collisions(machineId: string, fp: Fingerprint): { entry: LedgerEntry; fields: string[] }[] {
    const out: { entry: LedgerEntry; fields: string[] }[] = [];
    for (const entry of this.entries) {
      if (entry.machineId === machineId) continue;
      const fields: string[] = [];
      if (entry.fingerprint.machineIdHash === fp.machineIdHash) fields.push("machine-id");
      const sharedKeys = entry.fingerprint.sshHostKeyFingerprints.filter((k) =>
        fp.sshHostKeyFingerprints.includes(k),
      );
      if (sharedKeys.length > 0) fields.push("ssh-host-key");
      if (
        entry.fingerprint.appIdHash &&
        fp.appIdHash &&
        entry.fingerprint.appIdHash === fp.appIdHash
      ) {
        fields.push("app-id");
      }
      if (fields.length > 0) out.push({ entry, fields });
    }
    return out;
  }

  private save(): void {
    if (!this.path) return;
    writeFileSync(this.path, JSON.stringify({ entries: this.entries }, null, 2) + "\n");
  }
}
