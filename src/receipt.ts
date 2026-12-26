import type { Receipt } from "./types.js";

/** Human-readable check table for the receipt. No secret material, ever. */
export function renderReceipt(receipt: Receipt): string {
  const lines: string[] = [];
  lines.push(`Porta receipt`);
  lines.push(`Rule: ${receipt.rule}`);
  lines.push(`Machine: ${receipt.machineId}${receipt.pointId ? `  Point: ${receipt.pointId}` : ""}${receipt.adopted ? "  (adopted raw fork)" : ""}`);
  lines.push(`State: ${receipt.state}`);
  lines.push(``);
  lines.push(`| Check | Scope | Result | Detail |`);
  lines.push(`| --- | --- | --- | --- |`);
  for (const check of receipt.checks) {
    const result = check.status === "pass" ? "pass" : `FAIL ${check.reason ?? ""}`.trim();
    const digest =
      check.digestMatch !== undefined
        ? ` digestMatch=${check.digestMatch} version=${check.version ?? ""}`
        : "";
    lines.push(`| ${check.id} | ${check.scope} | ${result} | ${check.detail}${digest} |`);
  }
  if (receipt.fixes.length > 0) {
    lines.push(``);
    lines.push(`Fixes applied:`);
    for (const fix of receipt.fixes) lines.push(`- ${fix}`);
  }
  lines.push(``);
  if (receipt.refusalReasons.length > 0) {
    lines.push(`Refused: ${receipt.refusalReasons.join(", ")}`);
    lines.push(`Egress stays none, no public route. The refusal is the proof.`);
  } else if (receipt.state === "RELEASED") {
    lines.push(`Released: egress applied${receipt.release.routed ? ", traffic routed" : ""}.`);
  } else if (receipt.state === "RELEASE_FAILED_ROLLED_BACK") {
    lines.push(`Release failed and egress was rolled back to none.`);
  } else if (receipt.state === "RELEASE_FAILED_ROLLBACK_FAILED") {
    const extra = receipt.release.rollbackError ? ` (${receipt.release.rollbackError})` : "";
    lines.push(
      `Release failed AND egress rollback failed${extra}. Manual check required: egress may still be open.`,
    );
  }
  return lines.join("\n") + "\n";
}
