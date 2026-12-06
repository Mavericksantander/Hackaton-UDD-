import crypto from "node:crypto";
import dns from "node:dns/promises";
import net from "node:net";
import { NextResponse } from "next/server";

export const ADMIN_COOKIE_NAME = "aduana_admin_session";
const ENCRYPTED_PREFIX = "enc:v1:";
const INSECURE_PLACEHOLDERS = new Set([
  "aduana_default_signing_secret",
  "change_me_for_audit_signatures",
  "changeme",
  "secret",
]);

let cachedVaultKey: Buffer | null = null;

export function getRequiredSigningSecret(): string {
  const secret = process.env.ADUANA_SIGNING_SECRET?.trim();
  if (!secret || secret.length < 16 || INSECURE_PLACEHOLDERS.has(secret)) {
    throw new Error(
      "Configuración insegura: define ADUANA_SIGNING_SECRET (mínimo 16 caracteres, sin valores por defecto) en .env.local."
    );
  }
  return secret;
}

export function getRequiredAdminKey(): string {
  const adminKey = process.env.ADUANA_ADMIN_KEY?.trim();
  if (!adminKey || adminKey.length < 12 || INSECURE_PLACEHOLDERS.has(adminKey)) {
    throw new Error(
      "Configuración insegura: define ADUANA_ADMIN_KEY (mínimo 12 caracteres) en .env.local para habilitar el Panel de Administración."
    );
  }
  return adminKey;
}

function getVaultKey(): Buffer {
  if (cachedVaultKey) return cachedVaultKey;
  const rawMaterial = process.env.ADUANA_VAULT_KEY?.trim() || getRequiredSigningSecret();
  cachedVaultKey = crypto.scryptSync(rawMaterial, "aduana-vault-at-rest-v1", 32);
  return cachedVaultKey;
}

function getAdminSessionSigningKey(): Buffer {
  const signingSecret = getRequiredSigningSecret();
  return crypto.createHmac("sha256", signingSecret).update("aduana-admin-session-v1").digest();
}

export function hashTokenSha256(rawToken: string): string {
  return crypto.createHash("sha256").update(rawToken, "utf8").digest("hex");
}

export function safeCompareStrings(a: string, b: string): boolean {
  const digestA = crypto.createHash("sha256").update(a, "utf8").digest();
  const digestB = crypto.createHash("sha256").update(b, "utf8").digest();
  return crypto.timingSafeEqual(digestA, digestB) && a.length === b.length;
}

export function isEncryptedSecret(value: string | null | undefined): boolean {
  return typeof value === "string" && value.startsWith(ENCRYPTED_PREFIX);
}

export function encryptVaultSecret(plaintext: string): string {
  if (isEncryptedSecret(plaintext)) return plaintext;
  const key = getVaultKey();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${ENCRYPTED_PREFIX}${iv.toString("hex")}:${tag.toString("hex")}:${encrypted.toString("hex")}`;
}

export function decryptVaultSecret(stored: string): string {
  if (!isEncryptedSecret(stored)) {
    return stored;
  }
  const rest = stored.slice(ENCRYPTED_PREFIX.length);
  const parts = rest.split(":");
  if (parts.length !== 3) {
    throw new Error("Secreto cifrado en Vault corrupto o con formato inválido.");
  }
  const [ivHex, tagHex, dataHex] = parts;
  const key = getVaultKey();
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, Buffer.from(ivHex, "hex"));
  decipher.setAuthTag(Buffer.from(tagHex, "hex"));
  const decrypted = Buffer.concat([
    decipher.update(Buffer.from(dataHex, "hex")),
    decipher.final(),
  ]);
  return decrypted.toString("utf8");
}

// --- Admin Authentication, Session & CSRF ---

export interface AdminSession {
  role: "admin";
  reviewerName: string;
  exp: number;
}

export function createAdminSessionToken(reviewerName: string, ttlSeconds = 12 * 3600): string {
  const cleanName = reviewerName.trim().slice(0, 64) || "Supervisor Seguridad";
  const now = Math.floor(Date.now() / 1000);
  const payload = {
    role: "admin" as const,
    reviewerName: cleanName,
    iat: now,
    exp: now + ttlSeconds,
    nonce: crypto.randomBytes(8).toString("hex"),
  };
  const encoded = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  const sig = crypto
    .createHmac("sha256", getAdminSessionSigningKey())
    .update(encoded, "utf8")
    .digest("base64url");
  return `${encoded}.${sig}`;
}

export function verifyAdminSessionToken(token: string | null | undefined): AdminSession | null {
  if (!token || !token.includes(".")) return null;
  const [encoded, sig] = token.split(".", 2);
  if (!encoded || !sig) return null;

  try {
    const expectedSig = crypto
      .createHmac("sha256", getAdminSessionSigningKey())
      .update(encoded, "utf8")
      .digest("base64url");

    if (!safeCompareStrings(sig, expectedSig)) {
      return null;
    }

    const parsed = JSON.parse(Buffer.from(encoded, "base64url").toString("utf8")) as {
      role?: string;
      reviewerName?: string;
      exp?: number;
    };

    const now = Math.floor(Date.now() / 1000);
    if (parsed.role !== "admin" || typeof parsed.exp !== "number" || parsed.exp <= now) {
      return null;
    }

    return {
      role: "admin",
      reviewerName: String(parsed.reviewerName || "Supervisor Seguridad").slice(0, 64),
      exp: parsed.exp,
    };
  } catch {
    return null;
  }
}

export function buildAdminCookieHeader(token: string, maxAgeSec = 12 * 3600): string {
  const parts = [
    `${ADMIN_COOKIE_NAME}=${token}`,
    "HttpOnly",
    "Path=/",
    "SameSite=Strict",
    `Max-Age=${maxAgeSec}`,
  ];
  if (process.env.NODE_ENV === "production") {
    parts.push("Secure");
  }
  return parts.join("; ");
}

export function buildClearAdminCookieHeader(): string {
  const parts = [
    `${ADMIN_COOKIE_NAME}=`,
    "HttpOnly",
    "Path=/",
    "SameSite=Strict",
    "Max-Age=0",
  ];
  if (process.env.NODE_ENV === "production") {
    parts.push("Secure");
  }
  return parts.join("; ");
}

function readCookieFromHeader(cookieHeader: string | null, name: string): string | null {
  if (!cookieHeader) return null;
  const pairs = cookieHeader.split(";");
  for (const pair of pairs) {
    const idx = pair.indexOf("=");
    if (idx === -1) continue;
    const k = pair.slice(0, idx).trim();
    if (k === name) {
      return decodeURIComponent(pair.slice(idx + 1).trim());
    }
  }
  return null;
}

function verifyCsrfOrigin(req: Request): boolean {
  const method = req.method.toUpperCase();
  if (method === "GET" || method === "HEAD" || method === "OPTIONS") {
    return true;
  }
  const origin = req.headers.get("origin");
  if (!origin) {
    // Non-browser API clients using explicit Authorization / X-Aduana-Admin-Key headers have no Origin
    return true;
  }
  try {
    const originUrl = new URL(origin);
    const hostHeader = req.headers.get("x-forwarded-host") || req.headers.get("host");
    if (!hostHeader) return false;
    return originUrl.host.toLowerCase() === hostHeader.toLowerCase();
  } catch {
    return false;
  }
}

export function getClientIp(req: Request): string {
  const forwarded = req.headers.get("x-forwarded-for");
  if (forwarded) {
    return forwarded.split(",")[0]!.trim().slice(0, 64);
  }
  return (req.headers.get("x-real-ip") || "local").trim().slice(0, 64);
}

export function requireAdminAuth(
  req: Request
): { ok: true; session: AdminSession } | { ok: false; response: NextResponse } {
  let expectedAdminKey: string;
  try {
    expectedAdminKey = getRequiredAdminKey();
    getRequiredSigningSecret();
  } catch (err) {
    return {
      ok: false,
      response: NextResponse.json({ error: (err as Error).message }, { status: 503 }),
    };
  }

  const clientIp = getClientIp(req);
  const rl = checkRateLimit(`admin_api:${clientIp}`, 180, 60_000);
  if (!rl.allowed) {
    return {
      ok: false,
      response: NextResponse.json(
        { error: "Demasiadas solicitudes administrativas. Intenta nuevamente en unos segundos." },
        { status: 429 }
      ),
    };
  }

  if (!verifyCsrfOrigin(req)) {
    return {
      ok: false,
      response: NextResponse.json(
        { error: "Bloqueado por protección CSRF: Origin inválido." },
        { status: 403 }
      ),
    };
  }

  // 1. Check explicit Admin API Key header (CLI / automated governance scripts)
  const headerKey =
    req.headers.get("x-aduana-admin-key")?.trim() ||
    (req.headers.get("authorization")?.startsWith("Bearer ")
      ? req.headers.get("authorization")!.slice(7).trim()
      : null);

  if (headerKey && safeCompareStrings(headerKey, expectedAdminKey)) {
    const reviewerHeader = req.headers.get("x-aduana-reviewer")?.trim().slice(0, 64);
    return {
      ok: true,
      session: {
        role: "admin",
        reviewerName: reviewerHeader || "Admin API",
        exp: Math.floor(Date.now() / 1000) + 3600,
      },
    };
  }

  // 2. Check signed HttpOnly cookie session
  const rawCookie = readCookieFromHeader(req.headers.get("cookie"), ADMIN_COOKIE_NAME);
  const session = verifyAdminSessionToken(rawCookie);
  if (session) {
    return { ok: true, session };
  }

  return {
    ok: false,
    response: NextResponse.json(
      {
        error: "No autorizado: inicia sesión como Administrador de Aduana para acceder a este recurso.",
        code: "ADMIN_AUTH_REQUIRED",
      },
      { status: 401 }
    ),
  };
}

// --- SSRF & Upstream URL Validation ---

function isPrivateOrReservedIpv4(ip: string): boolean {
  const parts = ip.split(".").map((n) => Number(n));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts;
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local / cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a >= 224) return true; // multicast & reserved
  return false;
}

function isPrivateOrReservedIp(ip: string): boolean {
  const normalized = ip.trim().toLowerCase();
  if (net.isIPv4(normalized)) {
    return isPrivateOrReservedIpv4(normalized);
  }
  if (net.isIPv6(normalized)) {
    if (normalized === "::1" || normalized === "::") return true;
    if (normalized.startsWith("fc") || normalized.startsWith("fd")) return true; // fc00::/7 ULA
    if (
      normalized.startsWith("fe8") ||
      normalized.startsWith("fe9") ||
      normalized.startsWith("fea") ||
      normalized.startsWith("feb")
    ) {
      return true; // fe80::/10 link-local
    }
    if (normalized.startsWith("::ffff:")) {
      const mappedV4 = normalized.slice(7);
      if (net.isIPv4(mappedV4)) {
        return isPrivateOrReservedIpv4(mappedV4);
      }
      return true;
    }
    return false;
  }
  return true;
}

export function validateUpstreamMcpUrl(rawUrl: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new Error("URL de conector MCP inválida.");
  }

  const allowInsecureHttp = process.env.ADUANA_ALLOW_INSECURE_HTTP_MCP === "true";
  if (parsed.protocol !== "https:" && !(allowInsecureHttp && parsed.protocol === "http:")) {
    throw new Error("Seguridad SSRF: solo se permiten endpoints MCP con protocolo HTTPS.");
  }

  if (parsed.username || parsed.password) {
    throw new Error("Seguridad SSRF: no se permiten credenciales incrustadas en la URL.");
  }

  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host === "metadata.google.internal"
  ) {
    throw new Error(`Seguridad SSRF: el host '${host}' está bloqueado por pertenecer a red interna/local.`);
  }

  if (net.isIP(host) && isPrivateOrReservedIp(host)) {
    throw new Error(`Seguridad SSRF: la dirección IP '${host}' es privada o reservada.`);
  }

  return parsed;
}

export async function assertSafeUpstreamFetchTarget(rawUrl: string): Promise<URL> {
  const parsed = validateUpstreamMcpUrl(rawUrl);
  const host = parsed.hostname.replace(/^\[|\]$/g, "");

  if (!net.isIP(host)) {
    const records = await dns.lookup(host, { all: true, verbatim: true });
    if (!records || records.length === 0) {
      throw new Error(`No se pudo resolver DNS para '${host}'.`);
    }
    for (const rec of records) {
      if (isPrivateOrReservedIp(rec.address)) {
        throw new Error(
          `Seguridad SSRF (DNS Rebinding): '${host}' resuelve a una IP interna prohibida (${rec.address}).`
        );
      }
    }
  }

  return parsed;
}

export function isOfficialCromaEndpoint(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl.trim());
    if (parsed.protocol !== "https:") return false;
    if (parsed.hostname.toLowerCase() === "api.croma.run") return true;

    const configuredCroma = process.env.CROMA_MCP_URL?.trim();
    if (configuredCroma) {
      const cfgUrl = new URL(configuredCroma);
      return cfgUrl.protocol === "https:" && parsed.origin === cfgUrl.origin;
    }
    return false;
  } catch {
    return false;
  }
}

// --- Sliding Window Rate Limiting ---

interface RateBucket {
  timestamps: number[];
}

const rateBuckets = new Map<string, RateBucket>();

export function checkRateLimit(
  key: string,
  maxRequests: number,
  windowMs: number
): { allowed: boolean; remaining: number; retryAfterSec: number } {
  const now = Date.now();
  const cutoff = now - windowMs;

  if (rateBuckets.size > 2000) {
    for (const [k, b] of rateBuckets.entries()) {
      if (b.timestamps.every((t) => t <= cutoff)) {
        rateBuckets.delete(k);
      }
    }
  }

  let bucket = rateBuckets.get(key);
  if (!bucket) {
    bucket = { timestamps: [] };
    rateBuckets.set(key, bucket);
  }

  bucket.timestamps = bucket.timestamps.filter((t) => t > cutoff);
  if (bucket.timestamps.length >= maxRequests) {
    const oldest = bucket.timestamps[0] ?? now;
    const retryAfterSec = Math.max(1, Math.ceil((oldest + windowMs - now) / 1000));
    return { allowed: false, remaining: 0, retryAfterSec };
  }

  bucket.timestamps.push(now);
  return {
    allowed: true,
    remaining: Math.max(0, maxRequests - bucket.timestamps.length),
    retryAfterSec: 0,
  };
}
