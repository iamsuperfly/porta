export type GateState =
  | "QUARANTINED"
  | "CHECKING"
  | "REFUSED"
  | "FIXING"
  | "RECHECKING"
  | "RELEASING"
  | "RELEASED"
  | "RELEASE_FAILED_ROLLED_BACK"
  | "RELEASE_FAILED_ROLLBACK_FAILED";

const transitions: Record<GateState, readonly GateState[]> = {
  QUARANTINED: ["CHECKING"],
  CHECKING: ["REFUSED", "RELEASING"],
  REFUSED: ["FIXING", "CHECKING"],
  FIXING: ["RECHECKING", "REFUSED"],
  RECHECKING: ["REFUSED", "RELEASING"],
  RELEASING: ["RELEASED", "RELEASE_FAILED_ROLLED_BACK", "RELEASE_FAILED_ROLLBACK_FAILED"],
  RELEASED: [],
  RELEASE_FAILED_ROLLED_BACK: ["CHECKING"],
  RELEASE_FAILED_ROLLBACK_FAILED: ["CHECKING"],
};

/** Deterministic gate state machine. Code decides, no AI in the decision path. */
export class Gate {
  state: GateState = "QUARANTINED";
  readonly history: { state: GateState; at: string }[] = [
    { state: "QUARANTINED", at: new Date().toISOString() },
  ];

  move(to: GateState): void {
    if (!transitions[this.state].includes(to)) {
      throw new Error(`porta gate: illegal transition ${this.state} to ${to}`);
    }
    this.state = to;
    this.history.push({ state: to, at: new Date().toISOString() });
  }
}
