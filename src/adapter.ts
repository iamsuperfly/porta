import type { CheckerInput, CheckerOutput } from "./checker.js";
import type { FixInput, FixOutput } from "./guest.js";
import type { EgressPolicy, MachineView, RouteTarget, RouteView, SecretMeta } from "./types.js";

/**
 * The virtax surface Porta needs. Two implementations:
 * SdkAdapter drives the real virtax TypeScript SDK, FakeControlPlane runs
 * the same contract in memory for tests and the judge demo.
 */
export interface VirtaxAdapter {
  /** Fresh isolated network for one quarantined fork. */
  createQuarantineNetwork(name: string): Promise<{ id: string }>;

  /**
   * Fork a point into a quarantined machine: own network, egress none from
   * boot, no public route. SDK: image.point then machine.create with
   * device.net egress false.
   */
  forkQuarantined(options: {
    pointId: string;
    name: string;
    networkId: string;
    netName: string;
  }): Promise<MachineView>;

  getMachine(machineId: string): Promise<MachineView>;

  /** SDK: machine.setEgress. Live mutability (none to all and back without restart) proven on virtax 0.1.23. */
  setEgress(machineId: string, netName: string, egress: EgressPolicy): Promise<void>;

  /** Public ports and hosts currently routed to this machine. SDK: port.list, host.list. */
  listRoutes(machineId: string): Promise<RouteView[]>;

  /** SDK: port.point or host.point. Port switch-traffic onto a running fork proven on virtax 0.1.23; host route remains unproven on a real cluster. */
  route(target: RouteTarget, machineId: string): Promise<void>;

  /** Secret metadata only, never the value. SDK: secret.get, secret.getStore. */
  secretMeta(storeId: string, name: string): Promise<SecretMeta>;

  /**
   * Apply fresh secret references to the machine environment and secret
   * files. SDK: machine.setEnvironment, which replaces the whole
   * environment, so policy must list every env secret the app needs.
   */
  applySecrets(
    machineId: string,
    env: { name: string; storeId: string }[],
    files: { path: string; storeId: string; name: string }[],
  ): Promise<void>;

  /**
   * Run the inside checker through virtax exec, input JSON on stdin.
   * Throws or times out when the guest checker is dead or stalled, which the
   * controller treats as no attestation and refuses. Fail closed.
   */
  execChecker(machineId: string, input: CheckerInput): Promise<CheckerOutput>;

  /** Run the inside fixer through virtax exec, input JSON on stdin. */
  execFix(machineId: string, input: FixInput): Promise<FixOutput>;
}
