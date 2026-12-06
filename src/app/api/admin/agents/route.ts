import { NextResponse } from "next/server";
import { updateAgentStatusOrBudget } from "@/lib/db";
import { requireAdminAuth } from "@/lib/security";

export async function PATCH(req: Request) {
  const auth = requireAdminAuth(req);
  if (!auth.ok) return auth.response;

  const body = (await req.json()) as {
    agentId: string;
    active?: boolean;
    budgetLimit?: number;
    resetSpent?: boolean;
  };

  if (!body.agentId || typeof body.agentId !== "string") {
    return NextResponse.json({ error: "agentId requerido" }, { status: 400 });
  }

  if (
    body.budgetLimit !== undefined &&
    (typeof body.budgetLimit !== "number" ||
      !Number.isFinite(body.budgetLimit) ||
      body.budgetLimit < 0 ||
      body.budgetLimit > 1_000_000)
  ) {
    return NextResponse.json({ error: "budgetLimit inválido (0 - 1.000.000)" }, { status: 400 });
  }

  const updated = updateAgentStatusOrBudget(body.agentId, {
    active: typeof body.active === "boolean" ? body.active : undefined,
    budgetLimit: body.budgetLimit !== undefined ? Math.trunc(body.budgetLimit) : undefined,
    resetSpent: Boolean(body.resetSpent),
  });

  if (!updated) {
    return NextResponse.json({ error: "Agente no encontrado" }, { status: 404 });
  }

  return NextResponse.json(updated);
}
