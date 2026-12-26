import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";

/**
 * Two-step HMAC secret proof.
 *
 * At rotation time the operator computes expectedDigest =
 * HMAC(policySalt, secretValue) and gives the controller policySalt and
 * expectedDigest, never the raw secret.
 *
 * At check time the controller sends policySalt and a fresh runNonce to the
 * inside checker, never expectedDigest. The checker computes
 * inner = HMAC(policySalt, liveSecret) and returns
 * proof = HMAC(runNonce, inner). The controller verifies
 * proof == HMAC(runNonce, expectedDigest) in constant time.
 *
 * A replayed guest output fails on a new runNonce. The guest cannot fake a
 * match because it never sees expectedDigest. Neither controller nor receipt
 * ever holds the raw secret or a raw SHA-256 of it.
 */

function isEvenHex(value: string): boolean {
  return value.length > 0 && value.length % 2 === 0 && /^[0-9a-f]+$/i.test(value);
}

function isSha256Hex(value: string): boolean {
  return /^[0-9a-f]{64}$/i.test(value);
}

export function hmacHex(keyHex: string, data: Buffer | string): string {
  if (!isEvenHex(keyHex)) throw new Error("porta hmac: key must be non-empty even-length hex");
  return createHmac("sha256", Buffer.from(keyHex, "hex")).update(data).digest("hex");
}

/** Operator side, at rotation time. Porta itself never calls this with a live secret it holds. */
export function expectedDigest(policySaltHex: string, secretValue: string): string {
  return hmacHex(policySaltHex, secretValue);
}

/** Guest side: proof for one live secret value. */
export function proofFor(policySaltHex: string, runNonceHex: string, liveSecret: string): string {
  if (!isEvenHex(policySaltHex)) throw new Error("porta hmac: policySalt must be non-empty even-length hex");
  if (!isEvenHex(runNonceHex)) throw new Error("porta hmac: runNonce must be non-empty even-length hex");
  const inner = createHmac("sha256", Buffer.from(policySaltHex, "hex"))
    .update(liveSecret)
    .digest();
  return createHmac("sha256", Buffer.from(runNonceHex, "hex")).update(inner).digest("hex");
}

/** Controller side: constant-time verification of a guest proof. */
export function verifyProof(
  runNonceHex: string,
  expectedDigestHex: string,
  proofHex: string | null | undefined,
): boolean {
  if (!proofHex || !isEvenHex(runNonceHex) || !isSha256Hex(expectedDigestHex) || !isSha256Hex(proofHex)) {
    return false;
  }
  const wanted = createHmac("sha256", Buffer.from(runNonceHex, "hex"))
    .update(Buffer.from(expectedDigestHex, "hex"))
    .digest();
  const given = Buffer.from(proofHex, "hex");
  if (given.length !== wanted.length) return false;
  return timingSafeEqual(given, wanted);
}

export function freshNonce(): string {
  return randomBytes(32).toString("hex");
}

export function freshSalt(): string {
  return randomBytes(32).toString("hex");
}
