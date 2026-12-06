import { NextResponse } from "next/server";
import { upsertConnector, upsertPolicy } from "@/lib/db";
import { discoverRemoteMcpTools } from "@/lib/mcp-upstream";
import {
  isOfficialCromaEndpoint,
  requireAdminAuth,
  validateUpstreamMcpUrl,
} from "@/lib/security";
import type { DecisionType, DiscoveredToolInfo } from "@/lib/types";

export async function POST(req: Request) {
  const auth = requireAdminAuth(req);
  if (!auth.ok) return auth.response;

  try {
    const body = (await req.json()) as
      | { action: "discover"; endpointUrl: string; bearerToken?: string }
      | {
          action: "save";
          id: string;
          name: string;
          endpointUrl: string;
          bearerToken?: string;
          defaultCostCredits: number;
          defaultCacheTtlSec: number;
          dlpEnabled: boolean;
          antiInjectionEnabled: boolean;
          selectedTools: Array<{
            tool: DiscoveredToolInfo;
            decision: DecisionType;
          }>;
          targetAgentId?: string;
        };

    if (body.action === "discover") {
      const safeUrl = validateUpstreamMcpUrl(body.endpointUrl);
      const tokenToUse =
        body.bearerToken?.trim() ||
        (isOfficialCromaEndpoint(safeUrl.toString()) ? process.env.CROMA_API_KEY : undefined);

      const discovered = await discoverRemoteMcpTools(safeUrl.toString(), tokenToUse);
      return NextResponse.json(discovered);
    }

    if (body.action === "save") {
      const safeUrl = validateUpstreamMcpUrl(body.endpointUrl);
      const cleanId = body.id
        .toLowerCase()
        .replace(/[^a-z0-9_]/g, "_")
        .slice(0, 32);

      if (!cleanId) {
        return NextResponse.json({ error: "ID de conector inválido" }, { status: 400 });
      }

      const safeCost = Math.max(0, Math.min(10_000, Math.trunc(Number(body.defaultCostCredits) || 0)));
      const safeTtl = Math.max(0, Math.min(604_800, Math.trunc(Number(body.defaultCacheTtlSec) || 0)));
      const officialCroma = isOfficialCromaEndpoint(safeUrl.toString());

      const connector = upsertConnector({
        id: cleanId,
        name: String(body.name || cleanId).slice(0, 80),
        kind: "mcp",
        endpointUrl: safeUrl.toString(),
        authEnvVar: officialCroma ? "CROMA_API_KEY" : "CUSTOM_TOKEN",
        customBearerToken: body.bearerToken?.trim() || undefined,
        defaultCostCredits: safeCost,
        defaultCacheTtlSec: safeTtl,
        dlpEnabled: Boolean(body.dlpEnabled),
        antiInjectionEnabled: Boolean(body.antiInjectionEnabled),
        discoveredTools: body.selectedTools.slice(0, 200).map((s) => s.tool),
      });

      const agentId = body.targetAgentId || "*";
      for (const item of body.selectedTools.slice(0, 200)) {
        if (item.decision === "DENY") continue; // Default-deny already blocks unlisted tools
        upsertPolicy({
          id: `pol_auto_${cleanId}_${item.tool.name.slice(0, 24)}`,
          name: `${connector.name} · ${item.tool.name}`,
          agentId,
          connectorId: cleanId,
          toolPattern: item.tool.name,
          argConstraints: null,
          decision: item.decision,
          costCredits: safeCost,
          cacheTtlSec: item.decision === "REQUIRE_APPROVAL" ? 0 : safeTtl,
          description: `Regla creada por autodescubrimiento MCP (${item.decision}).`,
        });
      }

      return NextResponse.json({ connector, registeredTools: body.selectedTools.length });
    }

    return NextResponse.json({ error: "Acción no soportada" }, { status: 400 });
  } catch (err) {
    return NextResponse.json({ error: (err as Error).message }, { status: 400 });
  }
}
