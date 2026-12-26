import type { VirtaxAdapter } from "./adapter.js";
import type { CheckResult } from "./types.js";

export interface PointSecretDependency {
  storeId: string;
  name: string;
  version: string;
  /** Secret last-set time when the point was captured, when known. */
  lastSetAtCapture?: string;
}

/**
 * Point-to-secret reference guard, aimed at reported issue #2089: virtax
 * secret deletion does not count references held by points, so a store can
 * vanish while a point still needs it, and forks then start with unset env
 * secrets and stale secret files while reporting success.
 *
 * The SDK point object exposes no secret references, so Porta tracks the
 * dependencies itself at capture time and checks them before any fork from
 * that point is promoted.
 */
export class PointSecretGuard {
  private deps = new Map<string, PointSecretDependency[]>();

  register(pointId: string, dependencies: PointSecretDependency[]): void {
    this.deps.set(pointId, dependencies);
  }

  dependencies(pointId: string): PointSecretDependency[] {
    return this.deps.get(pointId) ?? [];
  }

  async check(
    adapter: VirtaxAdapter,
    pointId: string,
    remediated?: ReadonlySet<string>,
  ): Promise<CheckResult[]> {
    const results: CheckResult[] = [];
    for (const dep of this.dependencies(pointId)) {
      const meta = await adapter.secretMeta(dep.storeId, dep.name);
      if (!meta.storeExists) {
        results.push({
          id: `guard:${dep.name}`,
          scope: "guard",
          status: "fail",
          reason: "POINT_SECRET_BROKEN",
          detail: `point ${pointId} depends on secret ${dep.name} ${dep.version} but its store is gone`,
          version: dep.version,
        });
      } else if (!meta.exists) {
        results.push({
          id: `guard:${dep.name}`,
          scope: "guard",
          status: "fail",
          reason: "POINT_SECRET_BROKEN",
          detail: `point ${pointId} depends on secret ${dep.name} ${dep.version} but the secret is gone`,
          version: dep.version,
        });
      } else if (
        dep.lastSetAtCapture &&
        meta.lastSet &&
        meta.lastSet !== dep.lastSetAtCapture
      ) {
        if (remediated?.has(`${dep.storeId}:${dep.name}`)) {
          results.push({
            id: `guard:${dep.name}`,
            scope: "guard",
            status: "pass",
            detail: `secret ${dep.name} rotated after point ${pointId} was captured, remediated and verified in the live guest`,
            version: dep.version,
          });
        } else {
          results.push({
            id: `guard:${dep.name}`,
            scope: "guard",
            status: "fail",
            reason: "POINT_SECRET_STALE",
            detail: `secret ${dep.name} was set again after point ${pointId} was captured, fork would carry the older value`,
            version: dep.version,
          });
        }
      } else {
        results.push({
          id: `guard:${dep.name}`,
          scope: "guard",
          status: "pass",
          detail: `point dependency ${dep.name} ${dep.version} intact`,
          version: dep.version,
        });
      }
    }
    return results;
  }
}
