import { NextResponse } from "next/server";
import { toggleTamperSimulation, verifyLedgerIntegrity } from "@/lib/db";

export async function POST(req: Request) {
  const body = (await req.json()) as { action: "verify" | "toggle_tamper" };
  if (body.action === "toggle_tamper") {
    return NextResponse.json(toggleTamperSimulation());
  }
  return NextResponse.json(verifyLedgerIntegrity());
}
