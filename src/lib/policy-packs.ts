import { upsertPolicy } from "./db";
import type { PolicyPackTemplate, PolicyRule } from "./types";

export const POLICY_PACKS: PolicyPackTemplate[] = [
  {
    id: "pack_cmf_fintech",
    name: "Pack Fintech & Banca Regulada (CMF + SII)",
    sector: "Fintech / Seguros",
    description:
      "Habilita consultas de sanciones y normativa CMF + SII con caché de 24h (ahorro de créditos) y exige aprobación humana para crear monitores.",
    connectorId: "croma_chile",
    recommendedAgentId: "agent_fintech_cmf",
    rules: [
      {
        name: "Pack CMF — Sanciones y Normativa",
        toolPattern: "cmf_*",
        decision: "ALLOW",
        costCredits: 10,
        cacheTtlSec: 86400,
        description: "Consulta oficial CMF con caché de 24 horas.",
      },
      {
        name: "Pack SII — Jurisprudencia y Rol Avalúo",
        toolPattern: "sii_*",
        decision: "ALLOW",
        costCredits: 10,
        cacheTtlSec: 86400,
        description: "Oficios, circulares y avalúo fiscal SII.",
      },
      {
        name: "Pack Croma — Monitores con Aprobación",
        toolPattern: "create_monitor",
        decision: "REQUIRE_APPROVAL",
        costCredits: 15,
        cacheTtlSec: 0,
        description: "Suscripciones recurrentes exigen visto bueno humano.",
      },
    ],
  },
  {
    id: "pack_legal_chile",
    name: "Pack Estudio Legal & Compliance (BCN + PJUD + Contraloría)",
    sector: "Legal",
    description:
      "Autoriza búsqueda de leyes vigentes en Ley Chile, sentencias de Corte Suprema y dictámenes de Contraloría con caché larga.",
    connectorId: "croma_chile",
    recommendedAgentId: "agent_legal_chile",
    rules: [
      {
        name: "Pack Legal — Ley Chile BCN",
        toolPattern: "leychile_*",
        decision: "ALLOW",
        costCredits: 10,
        cacheTtlSec: 86400,
        description: "Normas y artículos vigentes en BCN.",
      },
      {
        name: "Pack Legal — Corte Suprema y Apelaciones",
        toolPattern: "pjud_*",
        decision: "ALLOW",
        costCredits: 10,
        cacheTtlSec: 86400,
        description: "Jurisprudencia del Poder Judicial.",
      },
      {
        name: "Pack Legal — Contraloría General",
        toolPattern: "contraloria_cl_*",
        decision: "ALLOW",
        costCredits: 10,
        cacheTtlSec: 86400,
        description: "Dictámenes administrativos CGR.",
      },
    ],
  },
  {
    id: "pack_core_human_gate",
    name: "Pack Core Bancario — Doble Llave Humana",
    sector: "Operaciones Críticas",
    description:
      "Permite lectura KYC con filtro DLP activo, exige aprobación humana hasta 5.000 UF y niega exportación cruda.",
    connectorId: "core_fintech",
    recommendedAgentId: "agent_fintech_cmf",
    rules: [
      {
        name: "Pack Core — Lectura KYC Filtrada",
        toolPattern: "fintech_customer_kyc",
        decision: "ALLOW",
        costCredits: 2,
        cacheTtlSec: 300,
        description: "Ficha KYC protegida con DLP y Anti-Injection.",
      },
      {
        name: "Pack Core — Línea de Crédito <= 5.000 UF",
        toolPattern: "fintech_approve_credit_line",
        decision: "REQUIRE_APPROVAL",
        costCredits: 5,
        cacheTtlSec: 0,
        argConstraints: { maxNumberField: { field: "monto_uf", max: 5000 } },
        description: "Requiere firma humana en Panel; montos sobre 5.000 UF se bloquean por Firewall.",
      },
      {
        name: "Pack Core — Bloqueo Volcado Secretos",
        toolPattern: "fintech_export_raw_secrets",
        decision: "DENY",
        costCredits: 0,
        cacheTtlSec: 0,
        description: "Bloqueo explícito de exfiltración.",
      },
    ],
  },
];

export function installPolicyPack(packId: string, targetAgentId?: string): PolicyRule[] {
  const pack = POLICY_PACKS.find((p) => p.id === packId);
  if (!pack) {
    throw new Error(`Policy Pack '${packId}' no encontrado.`);
  }

  const agentId = targetAgentId || pack.recommendedAgentId;
  const created: PolicyRule[] = [];

  for (const r of pack.rules) {
    const deterministicId = `pol_${pack.id}_${agentId}_${r.toolPattern.replace(/[^a-zA-Z0-9]/g, "")}`;
    created.push(
      upsertPolicy({
        id: deterministicId,
        name: r.name,
        agentId,
        connectorId: pack.connectorId,
        toolPattern: r.toolPattern,
        argConstraints: r.argConstraints ?? null,
        decision: r.decision,
        costCredits: r.costCredits,
        cacheTtlSec: r.cacheTtlSec,
        description: r.description,
      })
    );
  }

  return created;
}
