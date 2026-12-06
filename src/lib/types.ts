export type DecisionType = "ALLOW" | "REQUIRE_APPROVAL" | "DENY";

export type LedgerOutcome =
  | "ALLOW"
  | "CACHE_HIT"
  | "APPROVAL_PENDING"
  | "APPROVAL_GRANTED"
  | "APPROVAL_REJECTED"
  | "DENY"
  | "BUDGET_EXCEEDED"
  | "REVOKED"
  | "ERROR";

export interface AgentRecord {
  id: string;
  name: string;
  sector: string;
  token: string;
  active: boolean;
  budgetLimit: number;
  creditsSpent: number;
  creditsSaved: number;
  createdAt: string;
}

export interface DiscoveredToolInfo {
  name: string;
  description: string;
  inputSchema?: Record<string, unknown>;
}

export interface ConnectorRecord {
  id: string;
  name: string;
  kind: "mcp" | "internal";
  endpointUrl: string;
  authEnvVar: string;
  customBearerToken?: string;
  active: boolean;
  defaultCostCredits: number;
  defaultCacheTtlSec: number;
  dlpEnabled: boolean;
  antiInjectionEnabled: boolean;
  discoveredTools: DiscoveredToolInfo[];
  createdAt: string;
}

export interface ArgConstraint {
  maxNumberField?: { field: string; max: number; min?: number };
  allowedValues?: { field: string; values: string[] };
  blockedSubstrings?: string[];
}

export interface PolicyRule {
  id: string;
  name: string;
  agentId: string; // "*" or specific agentId
  connectorId: string;
  toolPattern: string; // exact name, prefix*, or *
  argConstraints: ArgConstraint | null;
  decision: DecisionType;
  costCredits: number;
  cacheTtlSec: number;
  description: string;
}

export interface ApprovalTicket {
  id: string;
  authorizationId: string;
  traceId: string;
  agentId: string;
  agentName: string;
  connectorId: string;
  toolName: string;
  argsJson: string;
  reason: string;
  costCredits: number;
  actionDigest?: string | null;
  status: "PENDING" | "PROCESSING" | "APPROVED" | "REJECTED";
  reviewerNote: string | null;
  resultJson: string | null;
  createdAt: string;
  decidedAt: string | null;
}

export interface LedgerEntry {
  seq: number;
  id: string;
  timestamp: string;
  traceId: string;
  authorizationId: string;
  agentId: string;
  agentName: string;
  connectorId: string;
  toolName: string;
  argsSanitizedJson: string;
  outcome: LedgerOutcome;
  layer: string;
  reason: string;
  creditsUsed: number;
  creditsSaved: number;
  latencyMs: number;
  policySnapshotJson: string;
  resultHash: string;
  prevHash: string;
  hash: string;
}

export interface IntegrityReport {
  valid: boolean;
  totalBlocks: number;
  brokenAtSeq: number | null;
  brokenReason: string | null;
  genesisHash: string;
  headHash: string;
  checkedAt: string;
  tamperDemoActive: boolean;
}

export interface PolicyPackTemplate {
  id: string;
  name: string;
  sector: string;
  description: string;
  connectorId: string;
  recommendedAgentId: string;
  rules: Array<{
    name: string;
    toolPattern: string;
    decision: DecisionType;
    costCredits: number;
    cacheTtlSec: number;
    description: string;
    argConstraints?: ArgConstraint | null;
  }>;
}
