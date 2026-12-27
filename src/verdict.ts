import type { Verdict } from "./types.js";

function escapeCell(text: string): string {
  return text.replace(/[\r\n]+/g, " ").replace(/\|/g, "\\|");
}

/** Human-readable check table for the verdict. No secret material, ever. */
export function renderVerdict(verdict: Verdict): string {
  const lines: string[] = [];
  lines.push(`Porta verdict`);
  lines.push(`Rule: ${verdict.rule}`);
  lines.push(`Machine: ${verdict.machineId}${verdict.pointId ? `  Point: ${verdict.pointId}` : ""}${verdict.adopted ? "  (adopted raw fork)" : ""}`);
  lines.push(`State: ${verdict.state}`);
  lines.push(``);
  lines.push(`| Check | Scope | Result | Detail |`);
  lines.push(`| --- | --- | --- | --- |`);
  for (const check of verdict.checks) {
    const result = check.status === "pass" ? "pass" : `FAIL ${check.reason ?? ""}`.trim();
    const digest =
      check.digestMatch !== undefined
        ? ` digestMatch=${check.digestMatch} version=${check.version ?? ""}`
        : "";
    lines.push(
      `| ${escapeCell(check.id)} | ${check.scope} | ${escapeCell(result)} | ${escapeCell(`${check.detail}${digest}`)} |`,
    );
  }
  if (verdict.fixes.length > 0) {
    lines.push(``);
    lines.push(`Fixes applied:`);
    for (const fix of verdict.fixes) lines.push(`- ${fix}`);
  }
  lines.push(``);
  if (verdict.refusalReasons.length > 0) {
    lines.push(`Refused: ${verdict.refusalReasons.join(", ")}`);
    lines.push(`Egress stays none, no public route. The refusal is the proof.`);
  } else if (verdict.state === "RELEASED") {
    lines.push(`Released: egress applied${verdict.release.routed ? ", traffic routed" : ""}.`);
  } else if (verdict.state === "RELEASE_FAILED_ROLLED_BACK") {
    lines.push(`Release failed and egress was rolled back to none.`);
  } else if (verdict.state === "RELEASE_FAILED_ROLLBACK_FAILED") {
    const extra = verdict.release.rollbackError ? ` (${verdict.release.rollbackError})` : "";
    lines.push(
      `Release failed AND egress rollback failed${extra}. Manual check required: egress may still be open.`,
    );
  }
  return lines.join("\n") + "\n";
}
