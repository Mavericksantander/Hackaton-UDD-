import crypto from "node:crypto";
import { getRequiredSigningSecret } from "./security";

export const GENESIS_HASH = "0".repeat(64);

/**
 * Deterministic JSON serializer so SHA-256 hashes never drift due to key order.
 */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map((item) => canonicalJson(item)).join(",") + "]";
  }
  const obj = value as Record<string, unknown>;
  const sortedKeys = Object.keys(obj).sort();
  const entries = sortedKeys
    .filter((k) => obj[k] !== undefined)
    .map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`);
  return "{" + entries.join(",") + "}";
}

export function sha256(input: string): string {
  return crypto.createHash("sha256").update(input, "utf8").digest("hex");
}

export interface BlockHashInput {
  seq: number;
  id: string;
  timestamp: string;
  traceId: string;
  authorizationId: string;
  agentId: string;
  connectorId: string;
  toolName: string;
  argsSanitizedJson: string;
  outcome: string;
  creditsUsed: number;
  creditsSaved: number;
  policySnapshotJson: string;
  resultHash: string;
  prevHash: string;
}

export function computeLedgerHash(block: BlockHashInput): string {
  const payload = canonicalJson({
    seq: block.seq,
    id: block.id,
    timestamp: block.timestamp,
    traceId: block.traceId,
    authorizationId: block.authorizationId,
    agentId: block.agentId,
    connectorId: block.connectorId,
    toolName: block.toolName,
    argsSanitizedJson: block.argsSanitizedJson,
    outcome: block.outcome,
    creditsUsed: block.creditsUsed,
    creditsSaved: block.creditsSaved,
    policySnapshotJson: block.policySnapshotJson,
    resultHash: block.resultHash,
    prevHash: block.prevHash,
  });
  return sha256(`${block.prevHash}|${payload}`);
}

export function computeCacheKey(
  connectorId: string,
  toolName: string,
  args: Record<string, unknown>
): string {
  return sha256(`${connectorId}::${toolName}::${canonicalJson(args)}`);
}

export function signEvidencePayload(payload: unknown): {
  algorithm: string;
  digestSha256: string;
  hmacSignature: string;
} {
  const secret = getRequiredSigningSecret();
  const serialized = canonicalJson(payload);
  const digestSha256 = sha256(serialized);
  const hmacSignature = crypto
    .createHmac("sha256", secret)
    .update(serialized, "utf8")
    .digest("hex");

  return {
    algorithm: "HMAC-SHA256",
    digestSha256,
    hmacSignature,
  };
}
