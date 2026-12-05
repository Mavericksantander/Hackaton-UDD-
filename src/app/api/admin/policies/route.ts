import { NextResponse } from "next/server";
import { deletePolicy, upsertPolicy } from "@/lib/db";
import { installPolicyPack } from "@/lib/policy-packs";
import type { PolicyRule } from "@/lib/types";

export async function POST(req: Request) {
  try {
    const body = (await req.json()) as
      | { action: "install_pack"; packId: string; agentId?: string }
      | { action: "upsert"; rule: Omit<PolicyRule, "id"> & { id?: string } };

    if (body.action === "install_pack") {
      const installed = installPolicyPack(body.packId, body.agentId);
      return NextResponse.json({ installedCount: installed.length, rules: installed });
    }

    if (body.action === "upsert") {
      const saved = upsertPolicy(body.rule);
      return NextResponse.json(saved);
    }

    return NextResponse.json({ error: "Acción inválida" }, { status: 400 });
  } catch (err) {
    return NextResponse.json({ error: (err as Error).message }, { status: 500 });
  }
}

export async function DELETE(req: Request) {
  const url = new URL(req.url);
  const id = url.searchParams.get("id");
  if (!id) {
    return NextResponse.json({ error: "id requerido" }, { status: 400 });
  }
  deletePolicy(id);
  return NextResponse.json({ deleted: id });
}
