export type EgressRule = {
  readonly action: "allow" | "deny";
  readonly to: string;
  readonly protocol?: "tcp" | "udp" | "icmp";
  readonly ports?: readonly (number | { readonly from: number; readonly to: number })[];
};

/** Porta egress policy. Maps to virtax Egress: none is false, all is true, rules pass through. */
export type EgressPolicy = "none" | "all" | readonly EgressRule[];

export interface Fingerprint {
  /** SHA-256 hex of the /etc/machine-id value. The raw id is an identifier, the hash keeps ledgers clean. */
  machineIdHash: string;
  /** Public SSH host key fingerprints, SHA256:... form. Public material, safe to store. */
  sshHostKeyFingerprints: string[];
  /** SHA-256 hex of the app id value, when the app keeps one. */
  appIdHash?: string;
}

export interface SecretExpectation {
  /** Secret name in its store, also the env var name for kind env. */
  name: string;
  storeId: string;
  kind: "env" | "file";
  /** Guest path for kind file. */
  path?: string;
  /** Human version label recorded in verdicts, for example v3. Never the value. */
  version: string;
  /**
   * Private controller material, never in verdicts, logs, or the repo.
   * policySalt and expectedDigest together allow offline guessing of weak
   * secrets, so the policy file that holds them stays out of git.
   * expectedDigest is HMAC(policySalt, secretValue) as hex, computed by the
   * operator at rotation time. Porta never holds the raw secret.
   */
  policySalt: string;
  expectedDigest: string;
}

export interface RouteTarget {
  type: "port" | "host";
  /** Public port id or host id in virtax. */
  id: string;
  /** Net name on the fork, for port routes. */
  net: string;
  /** Guest port traffic lands on. */
  port: number;
}

export interface Policy {
  parent: Fingerprint;
  parentGenerationId?: string;
  /** Refuse when the fork generation id equals the parent one, or is unreadable. */
  requireGenerationChange: boolean;
  secrets: SecretExpectation[];
  revokedPaths: string[];
  app: {
    /** Guest path of the app id file, when the app keeps one. */
    appIdPath?: string;
    /** Guest pidfile for the app process. */
    pidFile?: string;
    /** Substring matched against process cmdlines when no pidfile is given. */
    processMatch?: string;
    /** Shell command the fixer runs to restart the app. */
    restartCommand?: string;
  };
  identity: {
    machineIdPath: string;
    sshHostKeyPaths: string[];
    /** No guest path found on virtax 0.1.23 (boot_id is copied); keep requireGenerationChange false on 0.1.23. */
    generationIdPath: string;
  };
  release: {
    egress: EgressPolicy;
    /** Target net name when releasing egress (optional override for adopted/multi-net forks). */
    netName?: string;
    route?: RouteTarget;
  };
}

export const defaultIdentityPaths = {
  machineIdPath: "/etc/machine-id",
  sshHostKeyPaths: [
    "/etc/ssh/ssh_host_ed25519_key.pub",
    "/etc/ssh/ssh_host_rsa_key.pub",
    "/etc/ssh/ssh_host_ecdsa_key.pub",
  ],
  generationIdPath: "/run/porta/generation-id",
};

export type CheckScope = "controller" | "guest" | "ledger" | "guard";

export interface CheckResult {
  id: string;
  scope: CheckScope;
  status: "pass" | "fail";
  /** Named refusal reason when status is fail, for example EGRESS_NOT_NONE. */
  reason?: string;
  detail: string;
  /** For secret checks only: whether the digest proof matched, plus version label. */
  digestMatch?: boolean;
  version?: string;
}

export interface Verdict {
  tool: "porta";
  rule: "No fork goes live with its parent identity, stale secrets, or open egress.";
  machineId: string;
  pointId?: string;
  adopted: boolean;
  state: string;
  startedAt: string;
  finishedAt: string;
  checks: CheckResult[];
  fixes: string[];
  refusalReasons: string[];
  release: {
    attempted: boolean;
    egressApplied: boolean;
    routed: boolean;
    rolledBack: boolean;
    rollbackError?: string;
  };
}

export interface MachineView {
  id: string;
  name: string;
  phase: string;
  nets: { name: string; networkId: string; egress: EgressPolicy }[];
}

export interface RouteView {
  type: "port" | "host";
  id: string;
  machineId: string;
  port: number;
}

export interface SecretMeta {
  exists: boolean;
  storeExists: boolean;
  lastSet?: string;
  usedBy: string[];
}
