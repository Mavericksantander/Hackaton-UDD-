import crypto from "node:crypto";
import { canonicalJson, sha256 } from "./crypto-chain";
import {
  appendLedgerEntry,
  createApprovalTicket,
  getAgentById,
  getApprovalById,
  getCachedToolResponse,
  getConnectorById,
  listConnectors,
  listPolicies,
  setCachedToolResponse,
  updateApprovalDecision,
} from "./db";
import { sanitizeArgsForAudit, sanitizePayloadText } from "./dlp";
import { callInternalFintechTool, callRemoteMcpTool } from "./mcp-upstream";
import type { AgentRecord, ApprovalTicket, ConnectorRecord, LedgerEntry, PolicyRule } from "./types";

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

  candidates.sort((a, b) => scorePolicyMatch(b, agentId) - scorePolicyMatch(a, agentId));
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

  // Evaluate Argument Firewall Constraints
  if (best.argConstraints) {
    const { maxNumberField, allowedValues, blockedSubstrings } = best.argConstraints;
    if (maxNumberField) {
      const val = Number(args[maxNumberField.field]);
      if (!Number.isNaN(val) && val > maxNumberField.max) {
        return {
          decision: "DENY",
          matchedRule: best,
          layer: "Firewall:ArgBounds",
          reason: `Argumento fuera de límite: '${maxNumberField.field}' (${val}) supera el máximo permitido (${maxNumberField.max}) en '${best.name}'.`,
          costCredits: 0,
          cacheTtlSec: 0,
        };
      }
    }

    if (allowedValues) {
      const val = String(args[allowedValues.field] ?? "");
      if (val && !allowedValues.values.includes(val)) {
        return {
          decision: "DENY",
          matchedRule: best,
          layer: "Firewall:ArgAllowlist",
          reason: `Valor '${val}' en '${allowedValues.field}' no está en la lista blanca permitida.`,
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
  const sanitizedArgs = canonicalJson(sanitizeArgsForAudit(params.args));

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

  // STEP 2: Firewall & Policy Evaluation
  const policyEval = evaluateFirewall(freshAgent.id, connector, rawToolName, params.args);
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
    const ticket = createApprovalTicket({
      authorizationId,
      traceId,
      agentId: freshAgent.id,
      agentName: freshAgent.name,
      connectorId: connector.id,
      toolName: rawToolName,
      argsJson: JSON.stringify(params.args),
      reason: policyEval.reason,
      costCredits: policyEval.costCredits,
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
        if (updated && updated.status !== "PENDING") {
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
    const cached = getCachedToolResponse(connector.id, rawToolName, params.args);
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

  // STEP 4b: Budget Check
  const latestAgent = getAgentById(freshAgent.id) ?? freshAgent;
  if (latestAgent.creditsSpent + policyEval.costCredits > latestAgent.budgetLimit) {
    const msg = `PRESUPUESTO_AGOTADO: '${latestAgent.name}' lleva ${latestAgent.creditsSpent}/${latestAgent.budgetLimit} créditos y esta acción requiere ${policyEval.costCredits} créditos.`;
    const block = appendLedgerEntry({
      traceId,
      authorizationId,
      agentId: latestAgent.id,
      agentName: latestAgent.name,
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

  // STEP 5: Real Tool Execution (Vault credentials injected here) + DLP & Anti-Injection
  try {
    const rawResponse = await invokeRealProvider(connector, rawToolName, params.args);
    const sanitized = sanitizePayloadText(rawResponse, {
      dlpEnabled: connector.dlpEnabled,
      antiInjectionEnabled: connector.antiInjectionEnabled,
    });

    if (policyEval.cacheTtlSec > 0) {
      setCachedToolResponse(
        connector.id,
        rawToolName,
        params.args,
        sanitized.text,
        policyEval.costCredits,
        policyEval.cacheTtlSec
      );
    }

    const extraNotes =
      sanitized.flags.length > 0 ? ` · Filtros aplicados: ${sanitized.flags.join(", ")}` : "";

    // STEP 6: Hash-Chained Signed Ledger Record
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
}): Promise<ApprovalTicket> {
  const startedAt = Date.now();
  const ticket = getApprovalById(params.approvalId);
  if (!ticket) {
    throw new Error("Ticket de aprobación no encontrado.");
  }
  if (ticket.status !== "PENDING") {
    throw new Error(`El ticket ya fue resuelto (${ticket.status}).`);
  }

  const note = params.reviewerNote?.trim() || (params.decision === "APPROVED" ? "Aprobado en Panel" : "Rechazado en Panel");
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
      policySnapshotJson: canonicalJson({ approvalId: ticket.id, decision: "REJECTED" }),
      resultHash: sha256(note),
    });
    return updated;
  }

  // Approved -> check budget and execute real provider!
  const agent = getAgentById(ticket.agentId);
  const connector = getConnectorById(ticket.connectorId);
  if (!agent || !connector) {
    throw new Error("Agente o conector asociado ya no existe.");
  }

  if (agent.creditsSpent + ticket.costCredits > agent.budgetLimit) {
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
      policySnapshotJson: canonicalJson({ approvalId: ticket.id }),
      resultHash: sha256(msg),
    });
    return updated;
  }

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
    policySnapshotJson: canonicalJson({ approvalId: ticket.id, reviewerNote: note }),
    resultHash: sha256(sanitized.text),
  });

  return updated;
}
