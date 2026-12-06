import { NextResponse } from "next/server";
import { resolveApprovalTicket } from "@/lib/aduana-engine";
import { requireAdminAuth } from "@/lib/security";

export async function POST(req: Request) {
  const auth = requireAdminAuth(req);
  if (!auth.ok) return auth.response;

  try {
    const body = (await req.json()) as {
      approvalId: string;
      decision: "APPROVED" | "REJECTED";
      reviewerNote?: string;
    };

    if (
      !body.approvalId ||
      typeof body.approvalId !== "string" ||
      (body.decision !== "APPROVED" && body.decision !== "REJECTED")
    ) {
      return NextResponse.json({ error: "Parámetros inválidos" }, { status: 400 });
    }

    const updated = await resolveApprovalTicket({
      approvalId: body.approvalId,
      decision: body.decision,
      reviewerNote: typeof body.reviewerNote === "string" ? body.reviewerNote.slice(0, 280) : undefined,
      reviewerIdentity: auth.session.reviewerName,
    });
    return NextResponse.json(updated);
  } catch (err) {
    return NextResponse.json({ error: (err as Error).message }, { status: 500 });
  }
}
