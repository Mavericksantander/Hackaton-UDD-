import { NextResponse } from "next/server";
import { upsertConnector, upsertPolicy } from "@/lib/db";
import { discoverRemoteMcpTools } from "@/lib/mcp-upstream";
import type { DecisionType, DiscoveredToolInfo } from "@/lib/types";

export async function POST(req: Request) {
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
      const tokenToUse =
        body.bearerToken?.trim() ||
        (body.endpointUrl.includes("croma.run") ? process.env.CROMA_API_KEY : undefined);

      const discovered = await discoverRemoteMcpTools(body.endpointUrl, tokenToUse);
      return NextResponse.json(discovered);
    }

    if (body.action === "save") {
      const cleanId = body.id
        .toLowerCase()
        .replace(/[^a-z0-9_]/g, "_")
        .slice(0, 32);

      const connector = upsertConnector({
        id: cleanId,
        name: body.name,
        kind: "mcp",
        endpointUrl: body.endpointUrl,
        authEnvVar: body.endpointUrl.includes("croma.run") ? "CROMA_API_KEY" : "CUSTOM_TOKEN",
        customBearerToken: body.bearerToken?.trim() || undefined,
        defaultCostCredits: body.defaultCostCredits,
        defaultCacheTtlSec: body.defaultCacheTtlSec,
        dlpEnabled: body.dlpEnabled,
        antiInjectionEnabled: body.antiInjectionEnabled,
        discoveredTools: body.selectedTools.map((s) => s.tool),
      });

      const agentId = body.targetAgentId || "*";
      for (const item of body.selectedTools) {
        if (item.decision === "DENY") continue; // Default-deny already blocks unlisted tools
        upsertPolicy({
          id: `pol_auto_${cleanId}_${item.tool.name.slice(0, 24)}`,
          name: `${body.name} · ${item.tool.name}`,
          agentId,
          connectorId: cleanId,
          toolPattern: item.tool.name,
          argConstraints: null,
          decision: item.decision,
          costCredits: body.defaultCostCredits,
          cacheTtlSec: item.decision === "REQUIRE_APPROVAL" ? 0 : body.defaultCacheTtlSec,
          description: `Regla creada por autodescubrimiento MCP (${item.decision}).`,
        });
      }

      return NextResponse.json({ connector, registeredTools: body.selectedTools.length });
    }

    return NextResponse.json({ error: "Acción no soportada" }, { status: 400 });
  } catch (err) {
    return NextResponse.json({ error: (err as Error).message }, { status: 500 });
  }
}
