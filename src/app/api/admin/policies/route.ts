import { NextResponse } from "next/server";
import { deletePolicy, upsertPolicy } from "@/lib/db";
import { installPolicyPack } from "@/lib/policy-packs";
import { requireAdminAuth } from "@/lib/security";
import type { PolicyRule } from "@/lib/types";

const VALID_DECISIONS = new Set(["ALLOW", "REQUIRE_APPROVAL", "DENY"]);

export async function POST(req: Request) {
  const auth = requireAdminAuth(req);
  if (!auth.ok) return auth.response;

  try {
    const body = (await req.json()) as
      | { action: "install_pack"; packId: string; agentId?: string }
      | { action: "upsert"; rule: Omit<PolicyRule, "id"> & { id?: string } };

    if (body.action === "install_pack") {
      const installed = installPolicyPack(body.packId, body.agentId);
      return NextResponse.json({ installedCount: installed.length, rules: installed });
    }

    if (body.action === "upsert") {
      const r = body.rule;
      if (!r || !r.toolPattern?.trim() || !r.connectorId?.trim() || !VALID_DECISIONS.has(r.decision)) {
        return NextResponse.json({ error: "Regla inválida: verifica conector, patrón y decisión." }, { status: 400 });
      }
      const safeCost = Math.max(0, Math.min(10_000, Math.trunc(Number(r.costCredits) || 0)));
      const safeTtl = Math.max(0, Math.min(604_800, Math.trunc(Number(r.cacheTtlSec) || 0)));

      const saved = upsertPolicy({
        ...r,
        name: String(r.name || `Regla ${r.toolPattern}`).slice(0, 80),
        toolPattern: r.toolPattern.trim().slice(0, 80),
        costCredits: safeCost,
        cacheTtlSec: safeTtl,
        description: String(r.description || "").slice(0, 280),
      });
      return NextResponse.json(saved);
    }

    return NextResponse.json({ error: "Acción inválida" }, { status: 400 });
  } catch (err) {
    return NextResponse.json({ error: (err as Error).message }, { status: 400 });
  }
}

export async function DELETE(req: Request) {
  const auth = requireAdminAuth(req);
  if (!auth.ok) return auth.response;

  const url = new URL(req.url);
  const id = url.searchParams.get("id");
  if (!id) {
    return NextResponse.json({ error: "id requerido" }, { status: 400 });
  }
  deletePolicy(id);
  return NextResponse.json({ deleted: id });
}
