import { NextResponse } from "next/server";
import { executeActionThroughAduana } from "@/lib/aduana-engine";
import { getAgentById } from "@/lib/db";

export async function POST(req: Request) {
  try {
    const body = (await req.json()) as {
      agentId: string;
      toolName: string;
      args: Record<string, unknown>;
    };

    const agent = getAgentById(body.agentId);
    if (!agent) {
      return NextResponse.json({ error: "Agente no encontrado" }, { status: 404 });
    }

    const result = await executeActionThroughAduana({
      agent,
      toolName: body.toolName,
      args: body.args ?? {},
      waitForApprovalMs: 0, // Immediate return so UI shows pending approval banner right away
    });

    return NextResponse.json(result);
  } catch (err) {
    return NextResponse.json({ error: (err as Error).message }, { status: 500 });
  }
}
