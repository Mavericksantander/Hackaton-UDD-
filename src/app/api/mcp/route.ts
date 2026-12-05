import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import { getAgentByToken } from "@/lib/db";
import { createAduanaMcpServer } from "@/lib/mcp-gateway";

export const dynamic = "force-dynamic";

async function handleMcp(req: Request): Promise<Response> {
  const url = new URL(req.url);
  const authHeader = req.headers.get("authorization");
  const queryToken = url.searchParams.get("token");
  const agent = getAgentByToken(authHeader ?? queryToken);

  if (!agent) {
    return new Response(
      JSON.stringify({
        jsonrpc: "2.0",
        error: {
          code: -32001,
          message:
            "Aduana Auth Error: Token de agente inválido o ausente. Usa Authorization: Bearer <token_agente> o ?token=<token_agente>.",
        },
        id: null,
      }),
      {
        status: 401,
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
