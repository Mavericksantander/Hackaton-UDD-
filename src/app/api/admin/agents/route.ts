import { NextResponse } from "next/server";
import { updateAgentStatusOrBudget } from "@/lib/db";

export async function PATCH(req: Request) {
  const body = (await req.json()) as {
    agentId: string;
    active?: boolean;
    budgetLimit?: number;
    resetSpent?: boolean;
  };

  if (!body.agentId) {
    return NextResponse.json({ error: "agentId requerido" }, { status: 400 });
  }

  const updated = updateAgentStatusOrBudget(body.agentId, {
    active: body.active,
    budgetLimit: body.budgetLimit,
    resetSpent: body.resetSpent,
  });

  if (!updated) {
    return NextResponse.json({ error: "Agente no encontrado" }, { status: 404 });
  }

  return NextResponse.json(updated);
}
