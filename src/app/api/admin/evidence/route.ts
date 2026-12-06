import { NextResponse } from "next/server";
import { signEvidencePayload } from "@/lib/crypto-chain";
import {
  listAgents,
  listApprovals,
  listLedgerEntries,
  listPolicies,
  verifyLedgerIntegrity,
} from "@/lib/db";
import { requireAdminAuth } from "@/lib/security";

export const dynamic = "force-dynamic";

export async function GET(req: Request) {
  const auth = requireAdminAuth(req);
  if (!auth.ok) return auth.response;

  const integrity = verifyLedgerIntegrity();
  const agents = listAgents().map(({ token: _omit, ...safeAgent }) => safeAgent);
  const policies = listPolicies();
  const approvals = listApprovals(100);
  const ledger = listLedgerEntries(500).reverse(); // chronological order for regulator

  const reportBody = {
    schemaVersion: "aduana-cmf-evidence/1.0",
    generatedAt: new Date().toISOString(),
    exportedBy: auth.session.reviewerName,
    jurisdiction: "CL — Empresas Reguladas (CMF / Ley 21.521 Fintech)",
    integrityVerification: integrity,
    summary: {
      totalAgents: agents.length,
      activeRules: policies.length,
      humanReviewsCount: approvals.length,
      ledgerBlocksCount: ledger.length,
      totalCreditsUsed: agents.reduce((s, a) => s + a.creditsSpent, 0),
      totalCreditsSavedByCache: agents.reduce((s, a) => s + a.creditsSaved, 0),
    },
    agents,
    activePolicies: policies,
    humanApprovalsAudit: approvals,
    hashChainedLedger: ledger,
  };

  const signature = signEvidencePayload(reportBody);

  const signedBundle = {
    ...reportBody,
    cryptographicAttestation: signature,
  };

  return new NextResponse(JSON.stringify(signedBundle, null, 2), {
    status: 200,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Content-Disposition": `attachment; filename="evidencia-aduana-cmf-${Date.now()}.json"`,
    },
  });
}
