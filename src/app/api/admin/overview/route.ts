import { NextResponse } from "next/server";
import {
  listAgents,
  listApprovals,
  listConnectors,
  listLedgerEntries,
  listPolicies,
  verifyLedgerIntegrity,
} from "@/lib/db";
import { POLICY_PACKS } from "@/lib/policy-packs";
import { requireAdminAuth } from "@/lib/security";

export const dynamic = "force-dynamic";

export async function GET(req: Request) {
  const auth = requireAdminAuth(req);
  if (!auth.ok) return auth.response;

  const agents = listAgents();
  const connectors = listConnectors().map((c) => ({
    ...c,
    // Never leak custom bearer tokens to browser UI
    customBearerToken: c.customBearerToken ? "••••••••" : undefined,
    vaultConfigured:
      c.kind === "internal" ||
      Boolean(c.customBearerToken) ||
      Boolean(c.authEnvVar && process.env[c.authEnvVar]),
  }));
  const policies = listPolicies();
  const approvals = listApprovals(50);
  const ledger = listLedgerEntries(80);
  const integrity = verifyLedgerIntegrity();

  const totalSpent = agents.reduce((acc, a) => acc + a.creditsSpent, 0);
  const totalSaved = agents.reduce((acc, a) => acc + a.creditsSaved, 0);
  const blockedCount = ledger.filter(
    (e) => e.outcome === "DENY" || e.outcome === "BUDGET_EXCEEDED" || e.outcome === "REVOKED"
  ).length;
  const pendingApprovals = approvals.filter((a) => a.status === "PENDING").length;
  const cacheHits = ledger.filter((e) => e.outcome === "CACHE_HIT").length;

  return NextResponse.json({
    adminSession: {
      reviewerName: auth.session.reviewerName,
    },
    agents,
    connectors,
    policies,
    policyPacks: POLICY_PACKS,
    approvals,
    ledger,
    integrity,
    kpis: {
      totalEvents: integrity.totalBlocks,
      blockedCount,
      pendingApprovals,
      totalSpent,
      totalSaved,
      cacheHits,
    },
  });
}
