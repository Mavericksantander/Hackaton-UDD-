import { NextResponse } from "next/server";
import {
  buildAdminCookieHeader,
  buildClearAdminCookieHeader,
  checkRateLimit,
  createAdminSessionToken,
  getClientIp,
  getRequiredAdminKey,
  getRequiredSigningSecret,
  requireAdminAuth,
  safeCompareStrings,
} from "@/lib/security";

export const dynamic = "force-dynamic";

export async function GET(req: Request) {
  const auth = requireAdminAuth(req);
  if (!auth.ok) return auth.response;
  return NextResponse.json({
    authenticated: true,
    reviewerName: auth.session.reviewerName,
    exp: auth.session.exp,
  });
}

export async function POST(req: Request) {
  const clientIp = getClientIp(req);
  const loginRl = checkRateLimit(`admin_login_attempt:${clientIp}`, 8, 60_000);
  if (!loginRl.allowed) {
    return NextResponse.json(
      {
        error: `Demasiados intentos de inicio de sesión. Espera ${loginRl.retryAfterSec}s.`,
      },
      { status: 429 }
    );
  }

  let expectedAdminKey: string;
  try {
    expectedAdminKey = getRequiredAdminKey();
    getRequiredSigningSecret();
  } catch (err) {
    return NextResponse.json({ error: (err as Error).message }, { status: 503 });
  }

  let body: { adminKey?: string; reviewerName?: string };
  try {
    body = (await req.json()) as { adminKey?: string; reviewerName?: string };
  } catch {
    return NextResponse.json({ error: "Payload JSON inválido" }, { status: 400 });
  }

  const submittedKey = (body.adminKey || "").trim();
  if (!submittedKey || !safeCompareStrings(submittedKey, expectedAdminKey)) {
    return NextResponse.json(
      { error: "Clave de administrador inválida." },
      { status: 401 }
    );
  }

  const reviewerName =
    (body.reviewerName || "").trim().slice(0, 64) || "Camila Rojas · Oficial Compliance";
  const token = createAdminSessionToken(reviewerName);

  const res = NextResponse.json({
    authenticated: true,
    reviewerName,
  });
  res.headers.set("Set-Cookie", buildAdminCookieHeader(token));
  return res;
}

export async function DELETE() {
  const res = NextResponse.json({ authenticated: false });
  res.headers.set("Set-Cookie", buildClearAdminCookieHeader());
  return res;
}
