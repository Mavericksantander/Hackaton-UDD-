import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import { getAgentByToken } from "@/lib/db";
import { createAduanaMcpServer } from "@/lib/mcp-gateway";
import { checkRateLimit, getClientIp } from "@/lib/security";

export const dynamic = "force-dynamic";

async function handleMcp(req: Request): Promise<Response> {
  const url = new URL(req.url);
  const clientIp = getClientIp(req);

  // Reject tokens in URL query string so credentials never leak into access/proxy logs
  if (url.searchParams.has("token")) {
    return new Response(
      JSON.stringify({
        jsonrpc: "2.0",
        error: {
          code: -32002,
          message:
            "Aduana Security Policy: No se permiten tokens en la URL (?token=...). Envía el token únicamente en el header 'Authorization: Bearer <token_agente>'.",
        },
        id: null,
      }),
      {
        status: 400,
        headers: { "Content-Type": "application/json" },
      }
    );
  }

  const rl = checkRateLimit(`mcp_req:${clientIp}`, 90, 60_000);
  if (!rl.allowed) {
    return new Response(
      JSON.stringify({
        jsonrpc: "2.0",
        error: {
          code: -32005,
          message: `Rate limit excedido en Aduana MCP. Reintenta en ${rl.retryAfterSec}s.`,
        },
        id: null,
      }),
      {
        status: 429,
        headers: {
          "Content-Type": "application/json",
          "Retry-After": String(rl.retryAfterSec),
        },
      }
    );
  }

  const authHeader = req.headers.get("authorization");
  const isBearer = authHeader && /^Bearer\s+\S+$/i.test(authHeader.trim());
  const agent = isBearer ? getAgentByToken(authHeader) : null;

  if (!agent) {
    const authFailRl = checkRateLimit(`mcp_auth_fail:${clientIp}`, 12, 60_000);
    return new Response(
      JSON.stringify({
        jsonrpc: "2.0",
        error: {
          code: -32001,
          message: authFailRl.allowed
            ? "Aduana Auth Error: Token de agente inválido o ausente. Usa el header Authorization: Bearer <token_agente>."
            : "Demasiados intentos fallidos de autenticación. IP temporalmente limitada.",
        },
        id: null,
      }),
      {
        status: authFailRl.allowed ? 401 : 429,
        headers: { "Content-Type": "application/json" },
      }
    );
  }

  const transport = new WebStandardStreamableHTTPServerTransport({
    sessionIdGenerator: undefined,
  });

  const server = createAduanaMcpServer(agent);
  await server.connect(transport);
  return transport.handleRequest(req);
}

export async function POST(req: Request) {
  return handleMcp(req);
}

export async function GET(req: Request) {
  return handleMcp(req);
}

export async function DELETE(req: Request) {
  return handleMcp(req);
}
