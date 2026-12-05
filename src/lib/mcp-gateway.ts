import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { executeActionThroughAduana } from "./aduana-engine";
import { getAgentById, getApprovalById, listConnectors, listPolicies } from "./db";
import type { AgentRecord, DiscoveredToolInfo } from "./types";

export function createAduanaMcpServer(agent: AgentRecord): Server {
  const server = new Server(
    {
      name: "aduana-para-agentes",
      version: "1.0.0",
    },
    {
      capabilities: {
        tools: {},
      },
      instructions:
        "Estás conectado a través de Aduana para Agentes (Firewall por acción, caché/presupuesto y Caja Negra SHA-256). Usa aduana_whoami para ver tu presupuesto y reglas vigentes. Si una acción sensible devuelve PENDING_HUMAN_APPROVAL, espera el visto bueno del supervisor y consulta aduana_check_approval.",
    }
  );

  server.setRequestHandler(ListToolsRequestSchema, async () => {
    const tools: Array<{
      name: string;
      description: string;
      inputSchema: {
        type: "object";
        properties?: Record<string, object>;
        required?: string[];
      };
    }> = [
      {
        name: "aduana_whoami",
        description:
          "Muestra la identidad del agente en la Aduana, su presupuesto de créditos disponible, ahorro por caché y políticas activas.",
        inputSchema: {
          type: "object",
          properties: {},
        },
      },
      {
        name: "aduana_check_approval",
        description:
          "Consulta el estado y resultado de una acción sensible que quedó esperando aprobación humana (approval_id).",
        inputSchema: {
          type: "object",
          properties: {
            approval_id: {
              type: "string",
              description: "ID del ticket devuelto por la Aduana (ej. apr_...)",
            },
          },
          required: ["approval_id"],
        },
      },
    ];

    const connectors = listConnectors().filter((c) => c.active);
    const seen = new Set<string>(["aduana_whoami", "aduana_check_approval"]);

    for (const conn of connectors) {
      for (const t of conn.discoveredTools as DiscoveredToolInfo[]) {
        const exposedName = seen.has(t.name) ? `${conn.id}__${t.name}` : t.name;
        seen.add(exposedName);

        const rawSchema = (t.inputSchema ?? {}) as {
          properties?: Record<string, object>;
          required?: string[];
        };

        tools.push({
          name: exposedName,
          description: `[Aduana · ${conn.name}] ${t.description}`,
          inputSchema: {
            type: "object",
            properties: rawSchema.properties ?? {},
            ...(Array.isArray(rawSchema.required) ? { required: rawSchema.required } : {}),
          },
        });
      }
    }

    return { tools };
  });

  server.setRequestHandler(CallToolRequestSchema, async (request) => {
    const toolName = request.params.name;
    const args = (request.params.arguments ?? {}) as Record<string, unknown>;

    if (toolName === "aduana_whoami") {
      const fresh = getAgentById(agent.id) ?? agent;
      const rules = listPolicies().filter((p) => p.agentId === fresh.id || p.agentId === "*");

      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                agentId: fresh.id,
                name: fresh.name,
                sector: fresh.sector,
                active: fresh.active,
                budget: {
                  spent: fresh.creditsSpent,
                  limit: fresh.budgetLimit,
                  remaining: Math.max(0, fresh.budgetLimit - fresh.creditsSpent),
                  savedByCache: fresh.creditsSaved,
                },
                firewallDefault: "DENY (todo lo no listado abajo se bloquea)",
                activePolicies: rules.map((r) => ({
                  connector: r.connectorId,
                  toolPattern: r.toolPattern,
                  decision: r.decision,
                  costCredits: r.costCredits,
                  cacheTtlSec: r.cacheTtlSec,
                })),
              },
              null,
              2
            ),
          },
        ],
      };
    }

    if (toolName === "aduana_check_approval") {
      const approvalId = String(args.approval_id || "");
      const ticket = getApprovalById(approvalId);
      if (!ticket || ticket.agentId !== agent.id) {
        return {
          isError: true,
          content: [
            { type: "text", text: `Ticket '${approvalId}' no encontrado para este agente.` },
          ],
        };
      }

      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                approval_id: ticket.id,
                status: ticket.status,
                tool: ticket.toolName,
                reviewer_note: ticket.reviewerNote,
                decided_at: ticket.decidedAt,
                result: ticket.resultJson ? JSON.parse(ticket.resultJson) : null,
              },
              null,
              2
            ),
          },
        ],
      };
    }

    // Resolve connector mapping if non-prefixed name was called
    const connectors = listConnectors().filter((c) => c.active);
    let routedTool = toolName;
    if (!toolName.includes("__")) {
      const owner = connectors.find((c) => c.discoveredTools.some((t) => t.name === toolName));
      if (owner) {
        routedTool = `${owner.id}__${toolName}`;
      }
    }

    const res = await executeActionThroughAduana({
      agent,
      toolName: routedTool,
      args,
      waitForApprovalMs: 22000,
    });

    const footer = `\n\n---\n[Aduana Caja Negra · estado=${res.status} · auth=${res.authorizationId} · bloque=#${res.ledgerBlock.seq} · sha256=${res.ledgerBlock.hash.slice(0, 16)}…]`;

    return {
      isError: !res.ok,
      content: [{ type: "text", text: res.outputText + footer }],
    };
  });

  return server;
}
