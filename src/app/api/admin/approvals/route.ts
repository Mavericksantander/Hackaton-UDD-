import { NextResponse } from "next/server";
import { resolveApprovalTicket } from "@/lib/aduana-engine";

export async function POST(req: Request) {
  try {
    const body = (await req.json()) as {
      approvalId: string;
      decision: "APPROVED" | "REJECTED";
      reviewerNote?: string;
    };

    if (!body.approvalId || (body.decision !== "APPROVED" && body.decision !== "REJECTED")) {
      return NextResponse.json({ error: "Parámetros inválidos" }, { status: 400 });
    }

    const updated = await resolveApprovalTicket(body);
    return NextResponse.json(updated);
  } catch (err) {
    return NextResponse.json({ error: (err as Error).message }, { status: 500 });
  }
}
