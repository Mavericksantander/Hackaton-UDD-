import crypto from "node:crypto";
import { canonicalJson, sha256 } from "./crypto-chain";
import {
  appendLedgerEntry,
  claimPendingApprovalTicket,
  createApprovalTicket,
  getAgentById,
  getApprovalById,
  getCachedToolResponse,
  getConnectorById,
  listConnectors,
  listPolicies,
  refundAgentCredits,
  reserveAgentCredits,
  revertApprovalTicketToPending,
  setCachedToolResponse,
  updateApprovalDecision,
} from "./db";
import { sanitizeArgsForAudit, sanitizePayloadText } from "./dlp";
import { callInternalFintechTool, callRemoteMcpTool } from "./mcp-upstream";
import type {
  AgentRecord,
  ApprovalTicket,
  ConnectorRecord,
  DiscoveredToolInfo,
  LedgerEntry,
  PolicyRule,
} from "./types";

const MAX_ARGS_BYTES = 8_192; // 8 KB strict limit (never truncate)
const ZERO_WIDTH_IN_ARGS = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g;

function normalizeArgsStrings(value: unknown, depth = 0): unknown {
  if (depth > 8) return value;
  if (typeof value === "string") {
    return value.normalize("NFKC").replace(ZERO_WIDTH_IN_ARGS, "");
  }
  if (Array.isArray(value)) {
    return value.map((item) => normalizeArgsStrings(item, depth + 1));
  }
  if (value !== null && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = normalizeArgsStrings(v, depth + 1);
    }
    return out;
  }
  return value;
}

function computeActionDigest(params: {
  agentId: string;
  connectorId: string;
  toolName: string;
  args: Record<string, unknown>;
  policySnapshotJson: string;
}): string {
  return sha256(
    canonicalJson({
      agentId: params.agentId,
      connectorId: params.connectorId,
      toolName: params.toolName,
      args: params.args,
      policySnapshotJson: params.policySnapshotJson,
    })
  );
}

function hasForbiddenKeys(value: unknown, depth = 0): boolean {
  if (depth > 8) return true;
  if (!value || typeof value !== "object") return false;
  if (Array.isArray(value)) {
    return value.some((item) => hasForbiddenKeys(item, depth + 1));
  }
  const obj = value as Record<string, unknown>;
  for (const key of Object.keys(obj)) {
    if (key === "__proto__" || key === "constructor" || key === "prototype") {
      return true;
    }
    if (hasForbiddenKeys(obj[key], depth + 1)) {
      return true;
    }
  }
  return false;
}

export function validateToolArguments(
  args: unknown,
  toolMeta?: DiscoveredToolInfo
): { valid: true; normalizedArgs: Record<string, unknown> } | { valid: false; reason: string } {
  if (args === null || typeof args !== "object" || Array.isArray(args)) {
    return { valid: false, reason: "Los argumentos deben ser un objeto JSON válido." };
  }

  if (hasForbiddenKeys(args)) {
    return { valid: false, reason: "Argumentos bloqueados: claves reservadas de prototipo detectadas." };
  }

  const serialized = JSON.stringify(args);
  if (Buffer.byteLength(serialized, "utf8") > MAX_ARGS_BYTES) {
    return {
      valid: false,
      reason: `Payload de argumentos excede el tamaño máximo permitido (${MAX_ARGS_BYTES} bytes).`,
    };
  }

  const record = normalizeArgsStrings(args) as Record<string, unknown>;
  const schema = toolMeta?.inputSchema as
    | {
        properties?: Record<string, { type?: string }>;
        required?: string[];
      }
    | undefined;

  if (!schema) {
    return { valid: true, normalizedArgs: record };
  }

  if (schema.properties && typeof schema.properties === "object") {
    const allowedKeys = new Set(Object.keys(schema.properties));
    for (const key of Object.keys(record)) {
      if (!allowedKeys.has(key)) {
        return {
          valid: false,
          reason: `Esquema estricto: el campo '${key}' no está declarado ni permitido para esta herramienta.`,
        };
      }
    }
  }

  if (Array.isArray(schema.required)) {
    for (const reqKey of schema.required) {
      const val = record[reqKey];
      if (val === undefined || val === null) {
        return {
          valid: false,
          reason: `Esquema inválido: falta el campo obligatorio '${reqKey}'.`,
        };
      }
      if (typeof val === "string" && val.trim().length === 0) {
        return {
          valid: false,
          reason: `Esquema inválido: el campo obligatorio '${reqKey}' no puede estar vacío.`,
        };
      }
    }
  }

  if (schema.properties && typeof schema.properties === "object") {
    for (const [key, val] of Object.entries(record)) {
      if (val === undefined || val === null) continue;
      const propSpec = schema.properties[key];
      if (!propSpec?.type) continue;

      const expected = propSpec.type;
      if (expected === "string" && typeof val !== "string") {
        return { valid: false, reason: `Esquema inválido: '${key}' debe ser texto (string).` };
      }
      if (expected === "number" && (typeof val !== "number" || !Number.isFinite(val))) {
        return { valid: false, reason: `Esquema inválido: '${key}' debe ser un número finito.` };
      }
      if (expected === "integer" && (typeof val !== "number" || !Number.isInteger(val))) {
        return { valid: false, reason: `Esquema inválido: '${key}' debe ser un entero.` };
      }
      if (expected === "boolean" && typeof val !== "boolean") {
        return { valid: false, reason: `Esquema inválido: '${key}' debe ser booleano.` };
      }
      if (expected === "array" && !Array.isArray(val)) {
        return { valid: false, reason: `Esquema inválido: '${key}' debe ser un arreglo.` };
      }
      if (
        expected === "object" &&
        (typeof val !== "object" || val === null || Array.isArray(val))
      ) {
        return { valid: false, reason: `Esquema inválido: '${key}' debe ser un objeto.` };
      }
    }
  }

  return { valid: true, normalizedArgs: record };
}

function matchesToolPattern(pattern: string, toolName: string): boolean {
  if (pattern === "*") return true;
  if (pattern.endsWith("*")) {
    const prefix = pattern.slice(0, -1);
    return toolName.startsWith(prefix);
  }
  return pattern === toolName;
}

function scorePolicyMatch(rule: PolicyRule, agentId: string): number {
  let score = 0;
  if (rule.agentId === agentId) score += 100;
  else if (rule.agentId === "*") score += 10;

  if (rule.toolPattern === "*") score += 1;
  else if (rule.toolPattern.endsWith("*")) score += 20 + rule.toolPattern.length;
  else score += 50 + rule.toolPattern.length;

  return score;
}

export interface PolicyEvaluation {
  decision: "ALLOW" | "REQUIRE_APPROVAL" | "DENY";
  matchedRule: PolicyRule | null;
  layer: string;
  reason: string;
  costCredits: number;
  cacheTtlSec: number;
}

export function evaluateFirewall(
  agentId: string,
  connector: ConnectorRecord,
  toolName: string,
  args: Record<string, unknown>
): PolicyEvaluation {
  const allPolicies = listPolicies();
  const candidates = allPolicies.filter(
    (r) =>
      r.connectorId === connector.id &&
      (r.agentId === agentId || r.agentId === "*") &&
      matchesToolPattern(r.toolPattern, toolName)
  );

  if (candidates.length === 0) {
    return {
      decision: "DENY",
      matchedRule: null,
      layer: "Firewall:DefaultDeny",
      reason: `Bloqueado por Default-Deny: el agente '${agentId}' no posee regla autorizando '${toolName}' en '${connector.id}'.`,
      costCredits: 0,
      cacheTtlSec: 0,
    };
  }

  const decisionRank: Record<PolicyRule["decision"], number> = {
    DENY: 3,
    REQUIRE_APPROVAL: 2,
    ALLOW: 1,
  };
  candidates.sort(
    (a, b) =>
      decisionRank[b.decision] - decisionRank[a.decision] ||
      scorePolicyMatch(b, agentId) - scorePolicyMatch(a, agentId)
  );
  const best = candidates[0];

  if (best.decision === "DENY") {
    return {
      decision: "DENY",
      matchedRule: best,
      layer: "Policy:ExplicitDeny",
      reason: `Denegado por política '${best.name}': ${best.description}`,
      costCredits: 0,
      cacheTtlSec: 0,
    };
  }

  // Evaluate Strict Argument Firewall Constraints
  if (best.argConstraints) {
    const { maxNumberField, allowedValues, blockedSubstrings } = best.argConstraints;
    if (maxNumberField) {
      const rawVal = args[maxNumberField.field];
      const minAllowed = maxNumberField.min ?? 0;

      if (typeof rawVal !== "number" || !Number.isFinite(rawVal)) {
        return {
          decision: "DENY",
          matchedRule: best,
          layer: "Firewall:ArgBounds",
          reason: `Argumento inválido: '${maxNumberField.field}' debe ser un número finito en '${best.name}'.`,
          costCredits: 0,
          cacheTtlSec: 0,
        };
      }

      if (rawVal < minAllowed || rawVal > maxNumberField.max) {
        return {
          decision: "DENY",
          matchedRule: best,
          layer: "Firewall:ArgBounds",
          reason: `Argumento fuera de límite: '${maxNumberField.field}' (${rawVal}) debe estar entre ${minAllowed} y ${maxNumberField.max} en '${best.name}'.`,
          costCredits: 0,
          cacheTtlSec: 0,
        };
      }
    }

    if (allowedValues) {
      const rawVal = args[allowedValues.field];
      if (typeof rawVal !== "string" || !allowedValues.values.includes(rawVal)) {
        return {
          decision: "DENY",
          matchedRule: best,
          layer: "Firewall:ArgAllowlist",
          reason: `Valor '${String(rawVal ?? "")}' en '${allowedValues.field}' no está en la lista blanca permitida.`,
          costCredits: 0,
          cacheTtlSec: 0,
        };
      }
    }

    if (blockedSubstrings && blockedSubstrings.length > 0) {
      const serialized = JSON.stringify(args).toLowerCase();
      for (const sub of blockedSubstrings) {
        if (serialized.includes(sub.toLowerCase())) {
          return {
            decision: "DENY",
            matchedRule: best,
            layer: "Firewall:ArgPattern",
            reason: `Argumentos contienen patrón prohibido ('${sub}').`,
            costCredits: 0,
            cacheTtlSec: 0,
          };
        }
      }
    }
  }

  return {
    decision: best.decision,
    matchedRule: best,
    layer: best.decision === "REQUIRE_APPROVAL" ? "Policy:HumanGate" : "Policy:Allow",
    reason: best.description,
    costCredits: best.costCredits,
    cacheTtlSec: best.cacheTtlSec,
  };
}

export function resolveConnectorForTool(toolName: string): {
  connector: ConnectorRecord;
  rawToolName: string;
} | null {
  const connectors = listConnectors().filter((c) => c.active);

  // Support explicit prefix `connectorId__toolName`
  if (toolName.includes("__")) {
    const [prefix, rest] = toolName.split("__", 2);
    const match = connectors.find((c) => c.id === prefix);
    if (match) {
      return { connector: match, rawToolName: rest };
    }
  }

  for (const conn of connectors) {
    if (conn.discoveredTools.some((t) => t.name === toolName)) {
      return { connector: conn, rawToolName: toolName };
    }
  }

  // Fallback: if tool starts with known Chilean/Croma prefixes, route to croma_chile
  const croma = connectors.find((c) => c.id === "croma_chile");
  if (
    croma &&
    /^(cmf_|leychile_|sii_|pjud_|contraloria_|dt_cl_|suseso_|tc_cl_|tta_)/.test(toolName)
  ) {
    return { connector: croma, rawToolName: toolName };
  }

  return null;
}

async function invokeRealProvider(
  connector: ConnectorRecord,
  toolName: string,
  args: Record<string, unknown>
): Promise<string> {
  if (connector.kind === "internal") {
    return callInternalFintechTool(toolName, args);
  }
  return callRemoteMcpTool(connector, toolName, args);
}

export interface AduanaExecutionResult {
  ok: boolean;
  status:
    | "ALLOW"
    | "CACHE_HIT"
    | "PENDING_APPROVAL"
    | "APPROVAL_GRANTED"
    | "APPROVAL_REJECTED"
    | "DENY"
    | "BUDGET_EXCEEDED"
    | "REVOKED"
    | "ERROR";
  authorizationId: string;
  traceId: string;
  approvalId?: string;
  ledgerBlock: LedgerEntry;
  outputText: string;
  securityFlags: string[];
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export async function executeActionThroughAduana(params: {
  agent: AgentRecord;
  toolName: string;
  args: Record<string, unknown>;
  traceId?: string;
  waitForApprovalMs?: number;
}): Promise<AduanaExecutionResult> {
  const startedAt = Date.now();
  const traceId = params.traceId || `trc_${Date.now()}_${crypto.randomBytes(3).toString("hex")}`;
  const authorizationId = `auth_${crypto.randomBytes(6).toString("hex")}`;
  const safeArgsObj =
    params.args && typeof params.args === "object" && !Array.isArray(params.args)
      ? params.args
      : {};
  const sanitizedArgs = canonicalJson(sanitizeArgsForAudit(safeArgsObj));

  // Refresh agent state from SQLite
  const freshAgent = getAgentById(params.agent.id) ?? params.agent;

  // STEP 1: Identity & Instant Revocation Check
  if (!freshAgent.active) {
    const msg = `TOKEN_REVOCADO: El acceso del agente '${freshAgent.name}' está suspendido en la Aduana.`;
    const block = appendLedgerEntry({
      traceId,
      authorizationId,
      agentId: freshAgent.id,
      agentName: freshAgent.name,
      connectorId: "aduana_auth",
      toolName: params.toolName,
      argsSanitizedJson: sanitizedArgs,
      outcome: "REVOKED",
      layer: "Step1:Identity",
      reason: msg,
      creditsUsed: 0,
      creditsSaved: 0,
      latencyMs: Date.now() - startedAt,
      policySnapshotJson: canonicalJson({ agentActive: false }),
      resultHash: sha256(msg),
    });

    return {
      ok: false,
      status: "REVOKED",
      authorizationId,
      traceId,
      ledgerBlock: block,
      outputText: msg,
      securityFlags: ["AGENT_REVOKED"],
    };
  }

  const resolved = resolveConnectorForTool(params.toolName);
  if (!resolved) {
    const msg = `TOOL_NOT_REGISTERED: La herramienta '${params.toolName}' no existe en ningún conector activo de la Aduana.`;
    const block = appendLedgerEntry({
      traceId,
      authorizationId,
      agentId: freshAgent.id,
      agentName: freshAgent.name,
      connectorId: "unknown",
      toolName: params.toolName,
      argsSanitizedJson: sanitizedArgs,
      outcome: "DENY",
      layer: "Firewall:UnknownTool",
      reason: msg,
      creditsUsed: 0,
      creditsSaved: 0,
      latencyMs: Date.now() - startedAt,
      policySnapshotJson: canonicalJson({ defaultDeny: true }),
      resultHash: sha256(msg),
    });

    return {
      ok: false,
      status: "DENY",
      authorizationId,
      traceId,
      ledgerBlock: block,
      outputText: msg,
      securityFlags: ["DEFAULT_DENY"],
    };
  }

  const { connector, rawToolName } = resolved;

  // STEP 1b: Strict Schema & Argument Structure Validation
  const toolMeta = connector.discoveredTools.find((t) => t.name === rawToolName);
  const schemaCheck = validateToolArguments(params.args, toolMeta);
  if (!schemaCheck.valid) {
    const block = appendLedgerEntry({
      traceId,
      authorizationId,
      agentId: freshAgent.id,
      agentName: freshAgent.name,
      connectorId: connector.id,
      toolName: rawToolName,
      argsSanitizedJson: sanitizedArgs,
      outcome: "DENY",
      layer: "Firewall:SchemaValidation",
      reason: schemaCheck.reason,
      creditsUsed: 0,
      creditsSaved: 0,
      latencyMs: Date.now() - startedAt,
      policySnapshotJson: canonicalJson({ schemaValidation: "FAILED" }),
      resultHash: sha256(schemaCheck.reason),
    });

    return {
      ok: false,
      status: "DENY",
      authorizationId,
      traceId,
      ledgerBlock: block,
      outputText: `${schemaCheck.reason}\n[Aduana Evidencia: bloque #${block.seq} · hash ${block.hash.slice(0, 16)}…]`,
      securityFlags: ["Firewall:SchemaValidation"],
    };
  }

  const validArgs = schemaCheck.normalizedArgs;

  // STEP 2: Firewall & Policy Evaluation
  const policyEval = evaluateFirewall(freshAgent.id, connector, rawToolName, validArgs);
  const policySnapshot = canonicalJson({
    ruleId: policyEval.matchedRule?.id ?? "DEFAULT_DENY",
    decision: policyEval.decision,
    costCredits: policyEval.costCredits,
    cacheTtlSec: policyEval.cacheTtlSec,
  });

  // STEP 3c: DENY
  if (policyEval.decision === "DENY") {
    const block = appendLedgerEntry({
      traceId,
      authorizationId,
      agentId: freshAgent.id,
      agentName: freshAgent.name,
      connectorId: connector.id,
      toolName: rawToolName,
      argsSanitizedJson: sanitizedArgs,
      outcome: "DENY",
      layer: policyEval.layer,
      reason: policyEval.reason,
      creditsUsed: 0,
      creditsSaved: 0,
      latencyMs: Date.now() - startedAt,
      policySnapshotJson: policySnapshot,
      resultHash: sha256(policyEval.reason),
    });

    return {
      ok: false,
      status: "DENY",
      authorizationId,
      traceId,
      ledgerBlock: block,
      outputText: `${policyEval.reason}\n[Aduana Evidencia: bloque #${block.seq} · hash ${block.hash.slice(0, 16)}…]`,
      securityFlags: [policyEval.layer],
    };
  }

  // STEP 3b: REQUIRE HUMAN APPROVAL
  if (policyEval.decision === "REQUIRE_APPROVAL") {
    const actionDigest = computeActionDigest({
      agentId: freshAgent.id,
      connectorId: connector.id,
      toolName: rawToolName,
      args: validArgs,
      policySnapshotJson: policySnapshot,
    });

    const ticket = createApprovalTicket({
      authorizationId,
      traceId,
      agentId: freshAgent.id,
      agentName: freshAgent.name,
      connectorId: connector.id,
      toolName: rawToolName,
      argsJson: JSON.stringify(validArgs),
      reason: policyEval.reason,
      costCredits: policyEval.costCredits,
      actionDigest,
    });

    const pendingBlock = appendLedgerEntry({
      traceId,
      authorizationId,
      agentId: freshAgent.id,
      agentName: freshAgent.name,
      connectorId: connector.id,
      toolName: rawToolName,
      argsSanitizedJson: sanitizedArgs,
      outcome: "APPROVAL_PENDING",
      layer: "Step3b:HumanGate",
      reason: `Acción retenida esperando visto bueno humano (ticket ${ticket.id}).`,
      creditsUsed: 0,
      creditsSaved: 0,
      latencyMs: Date.now() - startedAt,
      policySnapshotJson: policySnapshot,
      resultHash: sha256(ticket.id),
    });

    const maxWait = params.waitForApprovalMs ?? 0;
    if (maxWait > 0) {
      const deadline = Date.now() + maxWait;
      while (Date.now() < deadline) {
        await sleep(600);
        const updated = getApprovalById(ticket.id);
        if (updated && (updated.status === "APPROVED" || updated.status === "REJECTED")) {
          if (updated.status === "APPROVED") {
            return {
              ok: true,
              status: "APPROVAL_GRANTED",
              authorizationId,
              traceId,
              approvalId: ticket.id,
              ledgerBlock: pendingBlock,
              outputText:
                updated.resultJson ||
                "Acción aprobada por supervisor humano y ejecutada correctamente.",
              securityFlags: ["HUMAN_APPROVED"],
            };
          } else {
            return {
              ok: false,
              status: "APPROVAL_REJECTED",
              authorizationId,
              traceId,
              approvalId: ticket.id,
              ledgerBlock: pendingBlock,
              outputText: `APROBACION_RECHAZADA: El supervisor rechazó la acción (${updated.reviewerNote || "sin comentario"}).`,
              securityFlags: ["HUMAN_REJECTED"],
            };
          }
        }
      }
    }

    return {
      ok: true,
      status: "PENDING_APPROVAL",
      authorizationId,
      traceId,
      approvalId: ticket.id,
      ledgerBlock: pendingBlock,
      outputText: JSON.stringify(
        {
          status: "PENDING_HUMAN_APPROVAL",
          approval_id: ticket.id,
          authorization_id: authorizationId,
          message:
            "Esta acción sensible quedó retenida en el Panel de la Aduana esperando aprobación de una persona. Una vez aprobada en el panel, consulta aduana_check_approval con este approval_id.",
        },
        null,
        2
      ),
      securityFlags: ["PENDING_HUMAN_APPROVAL"],
    };
  }

  // STEP 4a: Cache Check (0 credits if hit!)
  if (policyEval.cacheTtlSec > 0) {
    const cached = getCachedToolResponse(connector.id, rawToolName, validArgs);
    if (cached) {
      const sanitized = sanitizePayloadText(cached.responseJson, {
        dlpEnabled: connector.dlpEnabled,
        antiInjectionEnabled: connector.antiInjectionEnabled,
      });

      const block = appendLedgerEntry({
        traceId,
        authorizationId,
        agentId: freshAgent.id,
        agentName: freshAgent.name,
        connectorId: connector.id,
        toolName: rawToolName,
        argsSanitizedJson: sanitizedArgs,
        outcome: "CACHE_HIT",
        layer: "Step4:CacheHit",
        reason: `Respuesta entregada desde caché verificada (0 créditos cobrados; ahorrados ${policyEval.costCredits} créd.).`,
        creditsUsed: 0,
        creditsSaved: policyEval.costCredits,
        latencyMs: Date.now() - startedAt,
        policySnapshotJson: policySnapshot,
        resultHash: sha256(sanitized.text),
      });

      return {
        ok: true,
        status: "CACHE_HIT",
        authorizationId,
        traceId,
        ledgerBlock: block,
        outputText: sanitized.text,
        securityFlags: ["CACHE_HIT_0_CREDITS", ...sanitized.flags],
      };
    }
  }

  // STEP 4b: Atomic Budget Reservation (prevents parallel race conditions)
  const reservation = reserveAgentCredits(freshAgent.id, policyEval.costCredits);
  if (!reservation.reserved) {
    const snapAgent = reservation.agent ?? freshAgent;
    if (reservation.reason === "REVOKED") {
      const msg = `TOKEN_REVOCADO: El acceso del agente '${snapAgent.name}' fue suspendido antes de ejecutar.`;
      const block = appendLedgerEntry({
        traceId,
        authorizationId,
        agentId: snapAgent.id,
        agentName: snapAgent.name,
        connectorId: connector.id,
        toolName: rawToolName,
        argsSanitizedJson: sanitizedArgs,
        outcome: "REVOKED",
        layer: "Step1:Identity",
        reason: msg,
        creditsUsed: 0,
        creditsSaved: 0,
        latencyMs: Date.now() - startedAt,
        policySnapshotJson: policySnapshot,
        resultHash: sha256(msg),
      });
      return {
        ok: false,
        status: "REVOKED",
        authorizationId,
        traceId,
        ledgerBlock: block,
        outputText: msg,
        securityFlags: ["AGENT_REVOKED"],
      };
    }

    const msg = `PRESUPUESTO_AGOTADO: '${snapAgent.name}' lleva ${snapAgent.creditsSpent}/${snapAgent.budgetLimit} créditos y esta acción requiere ${policyEval.costCredits} créditos.`;
    const block = appendLedgerEntry({
      traceId,
      authorizationId,
      agentId: snapAgent.id,
      agentName: snapAgent.name,
      connectorId: connector.id,
      toolName: rawToolName,
      argsSanitizedJson: sanitizedArgs,
      outcome: "BUDGET_EXCEEDED",
      layer: "Step4:BudgetCap",
      reason: msg,
      creditsUsed: 0,
      creditsSaved: 0,
      latencyMs: Date.now() - startedAt,
      policySnapshotJson: policySnapshot,
      resultHash: sha256(msg),
    });

    return {
      ok: false,
      status: "BUDGET_EXCEEDED",
      authorizationId,
      traceId,
      ledgerBlock: block,
      outputText: msg,
      securityFlags: ["BUDGET_EXCEEDED"],
    };
  }

  const latestAgent = reservation.agent ?? freshAgent;

  // STEP 5: Real Tool Execution (Vault credentials injected here) + DLP & Anti-Injection
  try {
    const rawResponse = await invokeRealProvider(connector, rawToolName, validArgs);
    const sanitized = sanitizePayloadText(rawResponse, {
      dlpEnabled: connector.dlpEnabled,
      antiInjectionEnabled: connector.antiInjectionEnabled,
    });

    if (policyEval.cacheTtlSec > 0) {
      setCachedToolResponse(
        connector.id,
        rawToolName,
        validArgs,
        sanitized.text,
        policyEval.costCredits,
        policyEval.cacheTtlSec
      );
    }

    const extraNotes =
      sanitized.flags.length > 0 ? ` · Filtros aplicados: ${sanitized.flags.join(", ")}` : "";

    // STEP 6: Hash-Chained Signed Ledger Record (credits already atomically reserved)
    const block = appendLedgerEntry({
      traceId,
      authorizationId,
      agentId: latestAgent.id,
      agentName: latestAgent.name,
      connectorId: connector.id,
      toolName: rawToolName,
      argsSanitizedJson: sanitizedArgs,
      outcome: "ALLOW",
      layer: "Step5:VaultExecution",
      reason: `Ejecución autorizada (${policyEval.costCredits} créd.)${extraNotes}`,
      creditsUsed: policyEval.costCredits,
      creditsSaved: 0,
      latencyMs: Date.now() - startedAt,
      policySnapshotJson: policySnapshot,
      resultHash: sha256(sanitized.text),
      skipCreditSpendUpdate: true,
    });

    return {
      ok: true,
      status: "ALLOW",
      authorizationId,
      traceId,
      ledgerBlock: block,
      outputText: sanitized.text,
      securityFlags: sanitized.flags,
    };
  } catch (err) {
    // Refund reserved credits on upstream failure
    refundAgentCredits(latestAgent.id, policyEval.costCredits);

    const errMsg = `ERROR_PROVEEDOR: ${(err as Error).message}`;
    const block = appendLedgerEntry({
      traceId,
      authorizationId,
      agentId: latestAgent.id,
      agentName: latestAgent.name,
      connectorId: connector.id,
      toolName: rawToolName,
      argsSanitizedJson: sanitizedArgs,
      outcome: "ERROR",
      layer: "Step5:ProviderError",
      reason: errMsg,
      creditsUsed: 0,
      creditsSaved: 0,
      latencyMs: Date.now() - startedAt,
      policySnapshotJson: policySnapshot,
      resultHash: sha256(errMsg),
    });

    return {
      ok: false,
      status: "ERROR",
      authorizationId,
      traceId,
      ledgerBlock: block,
      outputText: errMsg,
      securityFlags: ["PROVIDER_ERROR"],
    };
  }
}

export async function resolveApprovalTicket(params: {
  approvalId: string;
  decision: "APPROVED" | "REJECTED";
  reviewerNote?: string;
  reviewerIdentity?: string;
}): Promise<ApprovalTicket> {
  const startedAt = Date.now();
  const existing = getApprovalById(params.approvalId);
  if (!existing) {
    throw new Error("Ticket de aprobación no encontrado.");
  }

  // Atomically claim the PENDING ticket so concurrent clicks cannot double-execute
  const ticket = claimPendingApprovalTicket(params.approvalId);
  if (!ticket) {
    throw new Error(`El ticket ya fue resuelto o está en proceso (${existing.status}).`);
  }

  const reviewerLabel = params.reviewerIdentity?.trim() || "Supervisor Admin";
  const rawNote =
    params.reviewerNote?.trim() ||
    (params.decision === "APPROVED" ? "Aprobado en Panel" : "Rechazado en Panel");
  const note = `[${reviewerLabel}] ${rawNote}`;
  const args = JSON.parse(ticket.argsJson) as Record<string, unknown>;
  const sanitizedArgs = canonicalJson(sanitizeArgsForAudit(args));

  if (params.decision === "REJECTED") {
    const updated = updateApprovalDecision(ticket.id, "REJECTED", note, null)!;
    appendLedgerEntry({
      traceId: ticket.traceId,
      authorizationId: ticket.authorizationId,
      agentId: ticket.agentId,
      agentName: ticket.agentName,
      connectorId: ticket.connectorId,
      toolName: ticket.toolName,
      argsSanitizedJson: sanitizedArgs,
      outcome: "APPROVAL_REJECTED",
      layer: "Step3b:HumanRejected",
      reason: `Rechazado por revisor humano: ${note}`,
      creditsUsed: 0,
      creditsSaved: 0,
      latencyMs: Date.now() - startedAt,
      policySnapshotJson: canonicalJson({
        approvalId: ticket.id,
        decision: "REJECTED",
        reviewer: reviewerLabel,
      }),
      resultHash: sha256(note),
    });
    return updated;
  }

  const agent = getAgentById(ticket.agentId);
  const connector = getConnectorById(ticket.connectorId);
  if (!agent || !connector) {
    revertApprovalTicketToPending(ticket.id);
    throw new Error("Agente o conector asociado ya no existe.");
  }

  // Re-verify agent was not revoked while ticket waited in queue
  if (!agent.active) {
    const msg = `Rechazo automático: el agente '${agent.name}' fue revocado antes de ejecutar el ticket.`;
    const updated = updateApprovalDecision(ticket.id, "REJECTED", msg, null)!;
    appendLedgerEntry({
      traceId: ticket.traceId,
      authorizationId: ticket.authorizationId,
      agentId: agent.id,
      agentName: agent.name,
      connectorId: connector.id,
      toolName: ticket.toolName,
      argsSanitizedJson: sanitizedArgs,
      outcome: "REVOKED",
      layer: "Step1:Identity",
      reason: msg,
      creditsUsed: 0,
      creditsSaved: 0,
      latencyMs: Date.now() - startedAt,
      policySnapshotJson: canonicalJson({ approvalId: ticket.id, agentActive: false }),
      resultHash: sha256(msg),
    });
    return updated;
  }

  // Re-verify policy was not switched to DENY while waiting
  const livePolicy = evaluateFirewall(agent.id, connector, ticket.toolName, args);
  if (livePolicy.decision === "DENY") {
    const msg = `Rechazo automático: la política cambió a DENY mientras el ticket esperaba aprobación (${livePolicy.reason}).`;
    const updated = updateApprovalDecision(ticket.id, "REJECTED", msg, null)!;
    appendLedgerEntry({
      traceId: ticket.traceId,
      authorizationId: ticket.authorizationId,
      agentId: agent.id,
      agentName: agent.name,
      connectorId: connector.id,
      toolName: ticket.toolName,
      argsSanitizedJson: sanitizedArgs,
      outcome: "DENY",
      layer: livePolicy.layer,
      reason: msg,
      creditsUsed: 0,
      creditsSaved: 0,
      latencyMs: Date.now() - startedAt,
      policySnapshotJson: canonicalJson({ approvalId: ticket.id, liveDecision: "DENY" }),
      resultHash: sha256(msg),
    });
    return updated;
  }

  // Verify cryptographic actionDigest so DB tampering of pending approval args is blocked
  if (ticket.actionDigest) {
    const livePolicySnapshot = canonicalJson({
      ruleId: livePolicy.matchedRule?.id ?? "DEFAULT_DENY",
      decision: livePolicy.decision,
      costCredits: livePolicy.costCredits,
      cacheTtlSec: livePolicy.cacheTtlSec,
    });
    const expectedDigest = computeActionDigest({
      agentId: agent.id,
      connectorId: connector.id,
      toolName: ticket.toolName,
      args,
      policySnapshotJson: livePolicySnapshot,
    });
    if (expectedDigest !== ticket.actionDigest) {
      const msg =
        "APROBACION_INVALIDADA: Los argumentos o la política del ticket fueron alterados desde su creación.";
      const updated = updateApprovalDecision(ticket.id, "REJECTED", msg, null)!;
      appendLedgerEntry({
        traceId: ticket.traceId,
        authorizationId: ticket.authorizationId,
        agentId: agent.id,
        agentName: agent.name,
        connectorId: connector.id,
        toolName: ticket.toolName,
        argsSanitizedJson: sanitizedArgs,
        outcome: "DENY",
        layer: "Step3b:ActionDigestMismatch",
        reason: msg,
        creditsUsed: 0,
        creditsSaved: 0,
        latencyMs: Date.now() - startedAt,
        policySnapshotJson: canonicalJson({ approvalId: ticket.id, digestMismatch: true }),
        resultHash: sha256(msg),
      });
      return updated;
    }
  }

  // Atomic budget reservation
  const reservation = reserveAgentCredits(agent.id, ticket.costCredits);
  if (!reservation.reserved) {
    const msg = `Rechazo automático por tope de presupuesto al intentar ejecutar ticket aprobado.`;
    const updated = updateApprovalDecision(ticket.id, "REJECTED", msg, null)!;
    appendLedgerEntry({
      traceId: ticket.traceId,
      authorizationId: ticket.authorizationId,
      agentId: agent.id,
      agentName: agent.name,
      connectorId: connector.id,
      toolName: ticket.toolName,
      argsSanitizedJson: sanitizedArgs,
      outcome: "BUDGET_EXCEEDED",
      layer: "Step4:BudgetCap",
      reason: msg,
      creditsUsed: 0,
      creditsSaved: 0,
      latencyMs: Date.now() - startedAt,
      policySnapshotJson: canonicalJson({ approvalId: ticket.id, reviewer: reviewerLabel }),
      resultHash: sha256(msg),
    });
    return updated;
  }

  try {
    const rawResult = await invokeRealProvider(connector, ticket.toolName, args);
    const sanitized = sanitizePayloadText(rawResult, {
      dlpEnabled: connector.dlpEnabled,
      antiInjectionEnabled: connector.antiInjectionEnabled,
    });

    const updated = updateApprovalDecision(ticket.id, "APPROVED", note, sanitized.text)!;

    appendLedgerEntry({
      traceId: ticket.traceId,
      authorizationId: ticket.authorizationId,
      agentId: agent.id,
      agentName: agent.name,
      connectorId: connector.id,
      toolName: ticket.toolName,
      argsSanitizedJson: sanitizedArgs,
      outcome: "APPROVAL_GRANTED",
      layer: "Step3b:HumanApproved",
      reason: `Aprobado por humano (${note}) y ejecutado (${ticket.costCredits} créd.).`,
      creditsUsed: ticket.costCredits,
      creditsSaved: 0,
      latencyMs: Date.now() - startedAt,
      policySnapshotJson: canonicalJson({
        approvalId: ticket.id,
        reviewer: reviewerLabel,
        reviewerNote: rawNote,
      }),
      resultHash: sha256(sanitized.text),
      skipCreditSpendUpdate: true,
    });

    return updated;
  } catch (err) {
    refundAgentCredits(agent.id, ticket.costCredits);
    revertApprovalTicketToPending(ticket.id);
    throw err;
  }
}
