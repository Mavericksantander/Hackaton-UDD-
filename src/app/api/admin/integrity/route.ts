import { NextResponse } from "next/server";
import { toggleTamperSimulation, verifyLedgerIntegrity } from "@/lib/db";
import { requireAdminAuth } from "@/lib/security";

export async function POST(req: Request) {
  const auth = requireAdminAuth(req);
  if (!auth.ok) return auth.response;

  const body = (await req.json()) as { action: "verify" | "toggle_tamper" };
  if (body.action === "toggle_tamper") {
    return NextResponse.json(toggleTamperSimulation());
  }
  return NextResponse.json(verifyLedgerIntegrity());
}
