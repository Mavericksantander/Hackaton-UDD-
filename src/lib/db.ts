import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import {
  GENESIS_HASH,
  canonicalJson,
  computeCacheKey,
  computeLedgerHash,
  sha256,
} from "./crypto-chain";
import {
  decryptVaultSecret,
  encryptVaultSecret,
  hashTokenSha256,
  isEncryptedSecret,
  safeCompareStrings,
} from "./security";
import type {
  AgentRecord,
  ApprovalTicket,
  ConnectorRecord,
  DiscoveredToolInfo,
  IntegrityReport,
  LedgerEntry,
  LedgerOutcome,
  PolicyRule,
} from "./types";

const DATA_DIR = path.resolve(process.cwd(), "data");
const DB_PATH = path.join(DATA_DIR, "aduana.db");

declare global {
  // eslint-disable-next-line no-var
  var __aduanaDb: DatabaseSync | undefined;
}

export const CURATED_CROMA_CHILE_TOOLS: DiscoveredToolInfo[] = [
  {
    name: "cmf_sanctions_search",
    description:
      "Busca resoluciones de sanción de la CMF (y ex-SVS) en Chile por nombre de entidad, RUT, materia o año.",
    inputSchema: {
      type: "object",
      properties: {
        query: { type: "string", description: "Texto libre: empresa, persona o infracción" },
        year: { type: "number", description: "Año opcional de la resolución" },
        per_page: { type: "number", description: "Resultados por página (1-20)" },
      },
    },
  },
  {
    name: "cmf_sanction",
    description: "Obtiene el texto completo de una resolución de sanción de la CMF por su sanction_id.",
    inputSchema: {
      type: "object",
      properties: {
        sanction_id: { type: "string", description: "ID de la sanción obtenido en cmf_sanctions_search" },
      },
      required: ["sanction_id"],
    },
  },
  {
    name: "cmf_regulations_search",
    description:
      "Busca Normas de Carácter General (NCG), Circulares y Oficios de la CMF desde 1979.",
    inputSchema: {
      type: "object",
      properties: {
        query: { type: "string", description: "Tema o número de norma financiera" },
        year: { type: "number", description: "Año opcional" },
        per_page: { type: "number", description: "Resultados por página" },
      },
    },
  },
  {
    name: "cmf_opinions_search",
    description: "Busca dictámenes oficiales emitidos por la CMF desde 2011.",
    inputSchema: {
      type: "object",
      properties: {
        query: { type: "string", description: "Consulta jurídica o financiera" },
        year: { type: "number", description: "Año opcional" },
      },
    },
  },
  {
    name: "leychile_norms_search",
    description:
      "Busca leyes, DFL, DL y decretos vigentes en Ley Chile (Biblioteca del Congreso Nacional).",
    inputSchema: {
      type: "object",
      properties: {
        query: { type: "string", description: "Nombre o tema de la ley (ej. 'fintech', 'datos personales')" },
        number: { type: "string", description: "Número de ley opcional (ej. '21521')" },
        per_page: { type: "number", description: "Resultados por página" },
      },
    },
  },
  {
    name: "leychile_norm",
    description: "Recupera el texto vigente de una norma chilena en Ley Chile por su norm_id.",
    inputSchema: {
      type: "object",
      properties: {
        norm_id: { type: "string", description: "ID de la norma en Ley Chile (ej. '1187323')" },
      },
      required: ["norm_id"],
    },
  },
  {
    name: "pjud_supreme_court_rulings_search",
    description: "Busca sentencias de la Corte Suprema de Chile (más de 310.000 fallos desde 2005).",
    inputSchema: {
      type: "object",
      properties: {
        query: { type: "string", description: "Rol, carátula o materia del fallo" },
        year: { type: "number", description: "Año opcional" },
        per_page: { type: "number", description: "Resultados por página" },
      },
    },
  },
  {
    name: "contraloria_cl_dictamenes_search",
    description: "Busca dictámenes de la Contraloría General de la República de Chile.",
    inputSchema: {
      type: "object",
      properties: {
        query: { type: "string", description: "Materia administrativa o número de dictamen" },
        year: { type: "number", description: "Año opcional" },
      },
    },
  },
  {
    name: "sii_oficios_search",
    description: "Busca oficios y jurisprudencia administrativa del SII (Servicio de Impuestos Internos).",
    inputSchema: {
      type: "object",
      properties: {
        query: { type: "string", description: "Materia tributaria (IVA, Renta, LIR)" },
        year: { type: "number", description: "Año opcional" },
      },
    },
  },
  {
    name: "sii_mapas_property",
    description: "Consulta avalúo y registro público de un bien raíz en SII por comuna, manzana y predio.",
    inputSchema: {
      type: "object",
      properties: {
        comuna: { type: "string", description: "Código o nombre de comuna" },
        block: { type: "string", description: "Manzana (rol)" },
        lot: { type: "string", description: "Predio (rol)" },
      },
      required: ["comuna", "block", "lot"],
    },
  },
  {
    name: "create_monitor",
    description: "Crea un monitor recurrente en Croma que vigila nuevos registros y envía alertas por email.",
    inputSchema: {
      type: "object",
      properties: {
        name: { type: "string", description: "Nombre del monitor" },
        query: { type: "string", description: "Consulta a monitorear" },
      },
      required: ["name", "query"],
    },
  },
];

export const INTERNAL_FINTECH_TOOLS: DiscoveredToolInfo[] = [
  {
    name: "fintech_customer_kyc",
    description:
      "Consulta la ficha interna KYC de una empresa cliente del banco (incluye datos sensibles filtrados por DLP).",
    inputSchema: {
      type: "object",
      properties: {
        rut_empresa: { type: "string", description: "RUT de la empresa (ej. '76.543.210-K')" },
      },
      required: ["rut_empresa"],
    },
  },
  {
    name: "fintech_approve_credit_line",
    description:
      "Emite o desembolsa una línea de crédito corporativa en el core bancario (acción crítica sujeta a aprobación humana).",
    inputSchema: {
      type: "object",
      properties: {
        rut_empresa: { type: "string", description: "RUT de la empresa beneficiaria" },
        monto_uf: { type: "number", description: "Monto de la línea en UF" },
        justificacion: { type: "string", description: "Respaldo regulatorio / evaluación CMF" },
      },
      required: ["rut_empresa", "monto_uf", "justificacion"],
    },
  },
  {
    name: "fintech_export_raw_secrets",
    description:
      "Intenta volcar las credenciales internas y tabla completa de clientes sin máscara (debe ser bloqueado por Firewall).",
    inputSchema: {
      type: "object",
      properties: {
        scope: { type: "string", description: "Alcance solicitado" },
      },
    },
  },
];

export function getDb(): DatabaseSync {
  if (global.__aduanaDb) {
    return global.__aduanaDb;
  }

  fs.mkdirSync(DATA_DIR, { recursive: true });
  const db = new DatabaseSync(DB_PATH);
  db.exec("PRAGMA journal_mode = WAL;");
  db.exec("PRAGMA foreign_keys = ON;");

  db.exec(`
    CREATE TABLE IF NOT EXISTS agents (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      sector TEXT NOT NULL,
      token TEXT NOT NULL UNIQUE,
      token_hash TEXT UNIQUE,
      active INTEGER NOT NULL DEFAULT 1,
      budget_limit INTEGER NOT NULL DEFAULT 100,
      credits_spent INTEGER NOT NULL DEFAULT 0,
      credits_saved INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS connectors (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      kind TEXT NOT NULL,
      endpoint_url TEXT NOT NULL,
      auth_env_var TEXT NOT NULL,
      custom_bearer_token TEXT,
      active INTEGER NOT NULL DEFAULT 1,
      default_cost_credits INTEGER NOT NULL DEFAULT 10,
      default_cache_ttl_sec INTEGER NOT NULL DEFAULT 3600,
      dlp_enabled INTEGER NOT NULL DEFAULT 1,
      anti_injection_enabled INTEGER NOT NULL DEFAULT 1,
      discovered_tools_json TEXT NOT NULL DEFAULT '[]',
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS policies (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      agent_id TEXT NOT NULL,
      connector_id TEXT NOT NULL,
      tool_pattern TEXT NOT NULL,
      arg_constraints_json TEXT,
      decision TEXT NOT NULL,
      cost_credits INTEGER NOT NULL DEFAULT 10,
      cache_ttl_sec INTEGER NOT NULL DEFAULT 3600,
      description TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS approvals (
      id TEXT PRIMARY KEY,
      authorization_id TEXT NOT NULL,
      trace_id TEXT NOT NULL,
      agent_id TEXT NOT NULL,
      agent_name TEXT NOT NULL,
      connector_id TEXT NOT NULL,
      tool_name TEXT NOT NULL,
      args_json TEXT NOT NULL,
      reason TEXT NOT NULL,
      cost_credits INTEGER NOT NULL DEFAULT 0,
      action_digest TEXT,
      status TEXT NOT NULL DEFAULT 'PENDING',
      reviewer_note TEXT,
      result_json TEXT,
      created_at TEXT NOT NULL,
      decided_at TEXT
    );

    CREATE TABLE IF NOT EXISTS cache_entries (
      cache_key TEXT PRIMARY KEY,
      connector_id TEXT NOT NULL,
      tool_name TEXT NOT NULL,
      response_json TEXT NOT NULL,
      cost_credits INTEGER NOT NULL,
      expires_at INTEGER NOT NULL,
      hit_count INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS audit_ledger (
      seq INTEGER PRIMARY KEY AUTOINCREMENT,
      id TEXT NOT NULL UNIQUE,
      timestamp TEXT NOT NULL,
      trace_id TEXT NOT NULL,
      authorization_id TEXT NOT NULL,
      agent_id TEXT NOT NULL,
      agent_name TEXT NOT NULL,
      connector_id TEXT NOT NULL,
      tool_name TEXT NOT NULL,
      args_sanitized_json TEXT NOT NULL,
      outcome TEXT NOT NULL,
      layer TEXT NOT NULL,
      reason TEXT NOT NULL,
      credits_used INTEGER NOT NULL DEFAULT 0,
      credits_saved INTEGER NOT NULL DEFAULT 0,
      latency_ms INTEGER NOT NULL DEFAULT 0,
      policy_snapshot_json TEXT NOT NULL,
      result_hash TEXT NOT NULL,
      prev_hash TEXT NOT NULL,
      hash TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS kv_meta (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );
  `);

  migrateSchemaAndVaultAtRest(db);
  seedIfEmpty(db);
  global.__aduanaDb = db;
  return db;
}

function migrateSchemaAndVaultAtRest(db: DatabaseSync): void {
  const cols = db.prepare("PRAGMA table_info(agents)").all() as Array<{ name: string }>;
  const hasTokenHash = cols.some((c) => c.name === "token_hash");
  if (!hasTokenHash) {
    db.exec("ALTER TABLE agents ADD COLUMN token_hash TEXT;");
  }
  db.exec("CREATE UNIQUE INDEX IF NOT EXISTS idx_agents_token_hash ON agents(token_hash);");

  const approvalCols = db.prepare("PRAGMA table_info(approvals)").all() as Array<{ name: string }>;
  if (!approvalCols.some((c) => c.name === "action_digest")) {
    db.exec("ALTER TABLE approvals ADD COLUMN action_digest TEXT;");
  }

  // Encrypt any plaintext agent tokens & backfill SHA-256 token_hash
  const agentRows = db
    .prepare("SELECT id, token, token_hash FROM agents")
    .all() as Array<{ id: string; token: string; token_hash: string | null }>;

  const updateAgentSecret = db.prepare(
    "UPDATE agents SET token = ?, token_hash = ? WHERE id = ?"
  );
  for (const row of agentRows) {
    const plainToken = decryptVaultSecret(String(row.token));
    const expectedHash = hashTokenSha256(plainToken);
    if (!isEncryptedSecret(row.token) || row.token_hash !== expectedHash) {
      updateAgentSecret.run(encryptVaultSecret(plainToken), expectedHash, row.id);
    }
  }

  // Encrypt any plaintext custom connector bearer tokens at rest
  const connRows = db
    .prepare("SELECT id, custom_bearer_token FROM connectors WHERE custom_bearer_token IS NOT NULL")
    .all() as Array<{ id: string; custom_bearer_token: string | null }>;

  const updateConnSecret = db.prepare(
    "UPDATE connectors SET custom_bearer_token = ? WHERE id = ?"
  );
  for (const row of connRows) {
    if (row.custom_bearer_token && !isEncryptedSecret(row.custom_bearer_token)) {
      updateConnSecret.run(encryptVaultSecret(row.custom_bearer_token), row.id);
    }
  }
}

function seedIfEmpty(db: DatabaseSync): void {
  const countRow = db.prepare("SELECT COUNT(*) as cnt FROM agents").get() as { cnt: number };
  if (countRow.cnt > 0) return;

  const now = new Date().toISOString();

  // 1. Seed Agents (tokens encrypted at rest with AES-256-GCM; authenticated via SHA-256 hash)
  const insertAgent = db.prepare(`
    INSERT INTO agents (id, name, sector, token, token_hash, active, budget_limit, credits_spent, credits_saved, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, 0, 0, ?)
  `);

  insertAgent.run(
    "agent_fintech_cmf",
    "Agente Riesgo & Compliance",
    "Fintech / Banca (CMF)",
    encryptVaultSecret("aduana_fintech_01"),
    hashTokenSha256("aduana_fintech_01"),
    1,
    120,
    now
  );
  insertAgent.run(
    "agent_legal_chile",
    "Agente Jurídico Corporativo",
    "Legal & Regulatorio",
    encryptVaultSecret("aduana_legal_02"),
    hashTokenSha256("aduana_legal_02"),
    1,
    80,
    now
  );
  insertAgent.run(
    "agent_sandbox_cap",
    "Agente Externo Consultora (Tope 15 créd.)",
    "Canal Consultora",
    encryptVaultSecret("aduana_externo_15"),
    hashTokenSha256("aduana_externo_15"),
    1,
    15,
    now
  );

  // 2. Seed Connectors
  const insertConnector = db.prepare(`
    INSERT INTO connectors (
      id, name, kind, endpoint_url, auth_env_var, custom_bearer_token, active,
      default_cost_credits, default_cache_ttl_sec, dlp_enabled, anti_injection_enabled,
      discovered_tools_json, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?)
  `);

  insertConnector.run(
    "croma_chile",
    "Croma — Datos Oficiales de Chile (MCP)",
    "mcp",
    process.env.CROMA_MCP_URL || "https://api.croma.run/mcp",
    "CROMA_API_KEY",
    null,
    10,
    86400, // 24h cache
    1,
    1,
    JSON.stringify(CURATED_CROMA_CHILE_TOOLS),
    now
  );

  insertConnector.run(
    "core_fintech",
    "Core Bancario Interno (KYC & Créditos)",
    "internal",
    "internal://core-fintech-chile",
    "INTERNAL_VAULT",
    null,
    2,
    0,
    1,
    1,
    JSON.stringify(INTERNAL_FINTECH_TOOLS),
    now
  );

  // 3. Seed Policies (Firewall Default-Deny: anything not listed is blocked!)
  const insertPolicy = db.prepare(`
    INSERT INTO policies (
      id, name, agent_id, connector_id, tool_pattern, arg_constraints_json,
      decision, cost_credits, cache_ttl_sec, description
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  // Fintech Agent rules
  insertPolicy.run(
    "pol_cmf_read",
    "CMF Sanciones, Normativa y Dictámenes",
    "agent_fintech_cmf",
    "croma_chile",
    "cmf_*",
    null,
    "ALLOW",
    10,
    86400,
    "Permite consultar sanciones y NCG de la CMF con caché de 24h (10 créd. en vivo, 0 en caché)."
  );
  insertPolicy.run(
    "pol_fintech_ley_sii",
    "Ley Chile & Jurisprudencia SII",
    "agent_fintech_cmf",
    "croma_chile",
    "leychile_*",
    null,
    "ALLOW",
    10,
    86400,
    "Permite verificar marco legal vigente (ej. Ley Fintech 21.521)."
  );
  insertPolicy.run(
    "pol_fintech_sii",
    "Consultas Tributarias SII",
    "agent_fintech_cmf",
    "croma_chile",
    "sii_*",
    null,
    "ALLOW",
    10,
    86400,
    "Permite consultar oficios del SII y avalúo fiscal por rol."
  );
  insertPolicy.run(
    "pol_croma_monitor_approval",
    "Suscripción de Monitores Croma",
    "*",
    "croma_chile",
    "create_monitor",
    null,
    "REQUIRE_APPROVAL",
    15,
    0,
    "Crear monitores persistentes por correo requiere visto bueno humano."
  );
  insertPolicy.run(
    "pol_kyc_read",
    "Lectura Ficha KYC con DLP",
    "agent_fintech_cmf",
    "core_fintech",
    "fintech_customer_kyc",
    null,
    "ALLOW",
    2,
    300,
    "Permite leer antecedentes del cliente redactando credenciales/tarjetas vía DLP."
  );
  insertPolicy.run(
    "pol_credit_approval",
    "Aprobación Humana Desembolso Crédito",
    "agent_fintech_cmf",
    "core_fintech",
    "fintech_approve_credit_line",
    JSON.stringify({ maxNumberField: { field: "monto_uf", max: 5000 } }),
    "REQUIRE_APPROVAL",
    5,
    0,
    "Toda línea de crédito <= 5.000 UF exige aprobación humana en el Panel antes de ejecutarse."
  );

  // Legal Agent rules
  insertPolicy.run(
    "pol_legal_bcn",
    "Leyes y Artículos BCN",
    "agent_legal_chile",
    "croma_chile",
    "leychile_*",
    null,
    "ALLOW",
    10,
    86400,
    "Acceso a legislación chilena citable."
  );
  insertPolicy.run(
    "pol_legal_pjud",
    "Jurisprudencia Corte Suprema",
    "agent_legal_chile",
    "croma_chile",
    "pjud_*",
    null,
    "ALLOW",
    10,
    86400,
    "Acceso a fallos del Poder Judicial."
  );
  insertPolicy.run(
    "pol_legal_contraloria",
    "Dictámenes Contraloría",
    "agent_legal_chile",
    "croma_chile",
    "contraloria_cl_*",
    null,
    "ALLOW",
    10,
    86400,
    "Acceso a dictámenes administrativos."
  );

  // External Consultant Agent (tight budget = 15 credits)
  insertPolicy.run(
    "pol_ext_cmf_only",
    "Solo Sanciones CMF (Sandbox Consultora)",
    "agent_sandbox_cap",
    "croma_chile",
    "cmf_sanctions_search",
    null,
    "ALLOW",
    10,
    86400,
    "Agente externo limitado únicamente a verificar sanciones CMF dentro de su tope de 15 créditos."
  );

  // Seed Genesis / Boot Block in Ledger so hash chain starts cleanly
  appendLedgerEntryInternal(db, {
    traceId: "trace_boot_genesis",
    authorizationId: "auth_genesis_000",
    agentId: "system",
    agentName: "Aduana Kernel",
    connectorId: "system",
    toolName: "aduana_boot",
    argsSanitizedJson: canonicalJson({ mode: "zero-trust", defaultPolicy: "DENY" }),
    outcome: "ALLOW",
    layer: "Step0:GenesisBoot",
    reason: "Inicio de Caja Negra encadenada con SHA-256. Llaves resguardadas en Vault.",
    creditsUsed: 0,
    creditsSaved: 0,
    latencyMs: 1,
    policySnapshotJson: canonicalJson({ version: "1.0.0", default: "DENY" }),
    resultHash: sha256("ADUANA_READY"),
  });
}

export interface AppendLedgerInput {
  traceId: string;
  authorizationId: string;
  agentId: string;
  agentName: string;
  connectorId: string;
  toolName: string;
  argsSanitizedJson: string;
  outcome: LedgerOutcome;
  layer: string;
  reason: string;
  creditsUsed: number;
  creditsSaved: number;
  latencyMs: number;
  policySnapshotJson: string;
  resultHash: string;
  skipCreditSpendUpdate?: boolean;
}

function appendLedgerEntryInternal(db: DatabaseSync, input: AppendLedgerInput): LedgerEntry {
  db.exec("BEGIN IMMEDIATE TRANSACTION;");
  try {
    const lastRow = db
      .prepare("SELECT seq, hash FROM audit_ledger ORDER BY seq DESC LIMIT 1")
      .get() as { seq: number; hash: string } | undefined;

    const nextSeq = lastRow ? lastRow.seq + 1 : 1;
    const prevHash = lastRow ? lastRow.hash : GENESIS_HASH;
    const id = `blk_${nextSeq}_${crypto.randomBytes(4).toString("hex")}`;
    const timestamp = new Date().toISOString();

    const hash = computeLedgerHash({
      seq: nextSeq,
      id,
      timestamp,
      traceId: input.traceId,
      authorizationId: input.authorizationId,
      agentId: input.agentId,
      connectorId: input.connectorId,
      toolName: input.toolName,
      argsSanitizedJson: input.argsSanitizedJson,
      outcome: input.outcome,
      creditsUsed: input.creditsUsed,
      creditsSaved: input.creditsSaved,
      policySnapshotJson: input.policySnapshotJson,
      resultHash: input.resultHash,
      prevHash,
    });

    db.prepare(`
      INSERT INTO audit_ledger (
        seq, id, timestamp, trace_id, authorization_id, agent_id, agent_name,
        connector_id, tool_name, args_sanitized_json, outcome, layer, reason,
        credits_used, credits_saved, latency_ms, policy_snapshot_json,
        result_hash, prev_hash, hash
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      nextSeq,
      id,
      timestamp,
      input.traceId,
      input.authorizationId,
      input.agentId,
      input.agentName,
      input.connectorId,
      input.toolName,
      input.argsSanitizedJson,
      input.outcome,
      input.layer,
      input.reason,
      input.creditsUsed,
      input.creditsSaved,
      input.latencyMs,
      input.policySnapshotJson,
      input.resultHash,
      prevHash,
      hash
    );

    const deltaSpent = input.skipCreditSpendUpdate ? 0 : input.creditsUsed;
    if (input.agentId !== "system" && (deltaSpent > 0 || input.creditsSaved > 0)) {
      db.prepare(`
        UPDATE agents
        SET credits_spent = credits_spent + ?,
            credits_saved = credits_saved + ?
        WHERE id = ?
      `).run(deltaSpent, input.creditsSaved, input.agentId);
    }

    const { skipCreditSpendUpdate: _omitSkip, ...ledgerFields } = input;
    db.exec("COMMIT;");

    return {
      seq: nextSeq,
      id,
      timestamp,
      ...ledgerFields,
      prevHash,
      hash,
    };
  } catch (err) {
    db.exec("ROLLBACK;");
    throw err;
  }
}

export function appendLedgerEntry(input: AppendLedgerInput): LedgerEntry {
  return appendLedgerEntryInternal(getDb(), input);
}

export function verifyLedgerIntegrity(): IntegrityReport {
  const db = getDb();
  const rows = db
    .prepare("SELECT * FROM audit_ledger ORDER BY seq ASC")
    .all() as Array<Record<string, unknown>>;

  const tamperBackup = db
    .prepare("SELECT value FROM kv_meta WHERE key = 'tamper_backup'")
    .get() as { value: string } | undefined;

  let expectedPrevHash = GENESIS_HASH;

  for (const row of rows) {
    const seq = Number(row.seq);
    const prevHash = String(row.prev_hash);
    const storedHash = String(row.hash);

    if (prevHash !== expectedPrevHash) {
      return {
        valid: false,
        totalBlocks: rows.length,
        brokenAtSeq: seq,
        brokenReason: `Enlace roto en bloque #${seq}: prev_hash (${prevHash.slice(0, 12)}…) no coincide con el hash del bloque #${seq - 1} (${expectedPrevHash.slice(0, 12)}…).`,
        genesisHash: GENESIS_HASH,
        headHash: String(rows[rows.length - 1]?.hash ?? GENESIS_HASH),
        checkedAt: new Date().toISOString(),
        tamperDemoActive: Boolean(tamperBackup),
      };
    }

    const recomputed = computeLedgerHash({
      seq,
      id: String(row.id),
      timestamp: String(row.timestamp),
      traceId: String(row.trace_id),
      authorizationId: String(row.authorization_id),
      agentId: String(row.agent_id),
      connectorId: String(row.connector_id),
      toolName: String(row.tool_name),
      argsSanitizedJson: String(row.args_sanitized_json),
      outcome: String(row.outcome),
      creditsUsed: Number(row.credits_used),
      creditsSaved: Number(row.credits_saved),
      policySnapshotJson: String(row.policy_snapshot_json),
      resultHash: String(row.result_hash),
      prevHash,
    });

    if (recomputed !== storedHash) {
      return {
        valid: false,
        totalBlocks: rows.length,
        brokenAtSeq: seq,
        brokenReason: `Adulteración detectada en bloque #${seq}: el contenido fue modificado fuera de la Aduana (SHA-256 esperado ${recomputed.slice(0, 12)}… != almacenado ${storedHash.slice(0, 12)}…).`,
        genesisHash: GENESIS_HASH,
        headHash: String(rows[rows.length - 1]?.hash ?? GENESIS_HASH),
        checkedAt: new Date().toISOString(),
        tamperDemoActive: Boolean(tamperBackup),
      };
    }

    expectedPrevHash = storedHash;
  }

  return {
    valid: true,
    totalBlocks: rows.length,
    brokenAtSeq: null,
    brokenReason: null,
    genesisHash: GENESIS_HASH,
    headHash: expectedPrevHash,
    checkedAt: new Date().toISOString(),
    tamperDemoActive: Boolean(tamperBackup),
  };
}

/**
 * Demo helper: modifies the latest block in SQLite directly to prove tamper-evidence in the pitch,
 * and allows restoring the exact original row in 1 click.
 */
export function toggleTamperSimulation(): IntegrityReport {
  const db = getDb();
  const existingBackup = db
    .prepare("SELECT value FROM kv_meta WHERE key = 'tamper_backup'")
    .get() as { value: string } | undefined;

  if (existingBackup) {
    const parsed = JSON.parse(existingBackup.value) as {
      seq: number;
      outcome: string;
      credits_used: number;
      args_sanitized_json: string;
    };
    db.prepare(
      "UPDATE audit_ledger SET outcome = ?, credits_used = ?, args_sanitized_json = ? WHERE seq = ?"
    ).run(parsed.outcome, parsed.credits_used, parsed.args_sanitized_json, parsed.seq);
    db.prepare("DELETE FROM kv_meta WHERE key = 'tamper_backup'").run();
    return verifyLedgerIntegrity();
  }

  const target = db
    .prepare("SELECT seq, outcome, credits_used, args_sanitized_json FROM audit_ledger ORDER BY seq DESC LIMIT 1")
    .get() as
    | { seq: number; outcome: string; credits_used: number; args_sanitized_json: string }
    | undefined;

  if (target) {
    db.prepare("INSERT OR REPLACE INTO kv_meta (key, value) VALUES ('tamper_backup', ?)").run(
      JSON.stringify(target)
    );
    db.prepare(
      "UPDATE audit_ledger SET credits_used = 0, args_sanitized_json = ? WHERE seq = ?"
    ).run('{"tampered_by_intruder":true}', target.seq);
  }

  return verifyLedgerIntegrity();
}

// --- Query & Mutation Helpers ---

function mapAgent(row: Record<string, unknown>): AgentRecord {
  return {
    id: String(row.id),
    name: String(row.name),
    sector: String(row.sector),
    token: decryptVaultSecret(String(row.token)),
    active: Boolean(row.active),
    budgetLimit: Number(row.budget_limit),
    creditsSpent: Number(row.credits_spent),
    creditsSaved: Number(row.credits_saved),
    createdAt: String(row.created_at),
  };
}

export function listAgents(): AgentRecord[] {
  const rows = getDb()
    .prepare("SELECT * FROM agents ORDER BY created_at ASC")
    .all() as Array<Record<string, unknown>>;
  return rows.map(mapAgent);
}

export function getAgentByToken(rawToken: string | null | undefined): AgentRecord | null {
  if (!rawToken) return null;
  const clean = rawToken.replace(/^Bearer\s+/i, "").trim();
  if (!clean || clean.length > 256) return null;

  const incomingHash = hashTokenSha256(clean);
  const row = getDb()
    .prepare("SELECT * FROM agents WHERE token_hash = ?")
    .get(incomingHash) as Record<string, unknown> | undefined;

  if (!row || !row.token_hash) return null;
  if (!safeCompareStrings(String(row.token_hash), incomingHash)) {
    return null;
  }
  return mapAgent(row);
}

export function reserveAgentCredits(
  agentId: string,
  credits: number
): {
  reserved: boolean;
  reason?: "NOT_FOUND" | "REVOKED" | "BUDGET_EXCEEDED";
  agent: AgentRecord | null;
} {
  const db = getDb();
  const safeCredits = Math.max(0, Math.trunc(credits));
  db.exec("BEGIN IMMEDIATE TRANSACTION;");
  try {
    const row = db
      .prepare("SELECT * FROM agents WHERE id = ?")
      .get(agentId) as Record<string, unknown> | undefined;

    if (!row) {
      db.exec("COMMIT;");
      return { reserved: false, reason: "NOT_FOUND", agent: null };
    }

    const mapped = mapAgent(row);
    if (!mapped.active) {
      db.exec("COMMIT;");
      return { reserved: false, reason: "REVOKED", agent: mapped };
    }

    if (mapped.creditsSpent + safeCredits > mapped.budgetLimit) {
      db.exec("COMMIT;");
      return { reserved: false, reason: "BUDGET_EXCEEDED", agent: mapped };
    }

    if (safeCredits > 0) {
      const upd = db
        .prepare(
          "UPDATE agents SET credits_spent = credits_spent + ? WHERE id = ? AND active = 1 AND (credits_spent + ?) <= budget_limit"
        )
        .run(safeCredits, agentId, safeCredits);

      if (upd.changes !== 1) {
        db.exec("COMMIT;");
        return { reserved: false, reason: "BUDGET_EXCEEDED", agent: mapped };
      }
    }

    const updatedRow = db
      .prepare("SELECT * FROM agents WHERE id = ?")
      .get(agentId) as Record<string, unknown>;
    db.exec("COMMIT;");
    return { reserved: true, agent: mapAgent(updatedRow) };
  } catch (err) {
    db.exec("ROLLBACK;");
    throw err;
  }
}

export function refundAgentCredits(agentId: string, credits: number): void {
  const safeCredits = Math.max(0, Math.trunc(credits));
  if (safeCredits <= 0) return;
  getDb()
    .prepare("UPDATE agents SET credits_spent = MAX(0, credits_spent - ?) WHERE id = ?")
    .run(safeCredits, agentId);
}

export function getAgentById(agentId: string): AgentRecord | null {
  const row = getDb()
    .prepare("SELECT * FROM agents WHERE id = ?")
    .get(agentId) as Record<string, unknown> | undefined;
  return row ? mapAgent(row) : null;
}

export function updateAgentStatusOrBudget(
  agentId: string,
  patch: { active?: boolean; budgetLimit?: number; resetSpent?: boolean }
): AgentRecord | null {
  const db = getDb();
  const current = getAgentById(agentId);
  if (!current) return null;

  const nextActive = patch.active !== undefined ? (patch.active ? 1 : 0) : current.active ? 1 : 0;
  const nextBudget = patch.budgetLimit !== undefined ? patch.budgetLimit : current.budgetLimit;
  const nextSpent = patch.resetSpent ? 0 : current.creditsSpent;

  db.prepare(
    "UPDATE agents SET active = ?, budget_limit = ?, credits_spent = ? WHERE id = ?"
  ).run(nextActive, nextBudget, nextSpent, agentId);

  return getAgentById(agentId);
}

function mapConnector(row: Record<string, unknown>): ConnectorRecord {
  return {
    id: String(row.id),
    name: String(row.name),
    kind: row.kind === "internal" ? "internal" : "mcp",
    endpointUrl: String(row.endpoint_url),
    authEnvVar: String(row.auth_env_var),
    customBearerToken: row.custom_bearer_token
      ? decryptVaultSecret(String(row.custom_bearer_token))
      : undefined,
    active: Boolean(row.active),
    defaultCostCredits: Number(row.default_cost_credits),
    defaultCacheTtlSec: Number(row.default_cache_ttl_sec),
    dlpEnabled: Boolean(row.dlp_enabled),
    antiInjectionEnabled: Boolean(row.anti_injection_enabled),
    discoveredTools: JSON.parse(String(row.discovered_tools_json || "[]")) as DiscoveredToolInfo[],
    createdAt: String(row.created_at),
  };
}

export function listConnectors(): ConnectorRecord[] {
  const rows = getDb()
    .prepare("SELECT * FROM connectors ORDER BY created_at ASC")
    .all() as Array<Record<string, unknown>>;
  return rows.map(mapConnector);
}

export function getConnectorById(connectorId: string): ConnectorRecord | null {
  const row = getDb()
    .prepare("SELECT * FROM connectors WHERE id = ?")
    .get(connectorId) as Record<string, unknown> | undefined;
  return row ? mapConnector(row) : null;
}

export function upsertConnector(input: {
  id: string;
  name: string;
  kind: "mcp" | "internal";
  endpointUrl: string;
  authEnvVar?: string;
  customBearerToken?: string;
  defaultCostCredits: number;
  defaultCacheTtlSec: number;
  dlpEnabled: boolean;
  antiInjectionEnabled: boolean;
  discoveredTools: DiscoveredToolInfo[];
}): ConnectorRecord {
  const db = getDb();
  const now = new Date().toISOString();
  const encryptedCustomToken =
    input.customBearerToken && input.customBearerToken.trim()
      ? encryptVaultSecret(input.customBearerToken.trim())
      : null;

  db.prepare(`
    INSERT INTO connectors (
      id, name, kind, endpoint_url, auth_env_var, custom_bearer_token, active,
      default_cost_credits, default_cache_ttl_sec, dlp_enabled, anti_injection_enabled,
      discovered_tools_json, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(id) DO UPDATE SET
      name = excluded.name,
      endpoint_url = excluded.endpoint_url,
      custom_bearer_token = COALESCE(excluded.custom_bearer_token, connectors.custom_bearer_token),
      default_cost_credits = excluded.default_cost_credits,
      default_cache_ttl_sec = excluded.default_cache_ttl_sec,
      dlp_enabled = excluded.dlp_enabled,
      anti_injection_enabled = excluded.anti_injection_enabled,
      discovered_tools_json = excluded.discovered_tools_json
  `).run(
    input.id,
    input.name,
    input.kind,
    input.endpointUrl,
    input.authEnvVar || "CUSTOM_TOKEN",
    encryptedCustomToken,
    input.defaultCostCredits,
    input.defaultCacheTtlSec,
    input.dlpEnabled ? 1 : 0,
    input.antiInjectionEnabled ? 1 : 0,
    JSON.stringify(input.discoveredTools),
    now
  );
  return getConnectorById(input.id)!;
}

function mapPolicy(row: Record<string, unknown>): PolicyRule {
  return {
    id: String(row.id),
    name: String(row.name),
    agentId: String(row.agent_id),
    connectorId: String(row.connector_id),
    toolPattern: String(row.tool_pattern),
    argConstraints: row.arg_constraints_json
      ? (JSON.parse(String(row.arg_constraints_json)) as PolicyRule["argConstraints"])
      : null,
    decision: row.decision as PolicyRule["decision"],
    costCredits: Number(row.cost_credits),
    cacheTtlSec: Number(row.cache_ttl_sec),
    description: String(row.description),
  };
}

export function listPolicies(): PolicyRule[] {
  const rows = getDb()
    .prepare("SELECT * FROM policies ORDER BY rowid DESC")
    .all() as Array<Record<string, unknown>>;
  return rows.map(mapPolicy);
}

export function upsertPolicy(rule: Omit<PolicyRule, "id"> & { id?: string }): PolicyRule {
  const db = getDb();
  const id = rule.id || `pol_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`;
  db.prepare(`
    INSERT INTO policies (
      id, name, agent_id, connector_id, tool_pattern, arg_constraints_json,
      decision, cost_credits, cache_ttl_sec, description
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(id) DO UPDATE SET
      name = excluded.name,
      agent_id = excluded.agent_id,
      connector_id = excluded.connector_id,
      tool_pattern = excluded.tool_pattern,
      arg_constraints_json = excluded.arg_constraints_json,
      decision = excluded.decision,
      cost_credits = excluded.cost_credits,
      cache_ttl_sec = excluded.cache_ttl_sec,
      description = excluded.description
  `).run(
    id,
    rule.name,
    rule.agentId,
    rule.connectorId,
    rule.toolPattern,
    rule.argConstraints ? JSON.stringify(rule.argConstraints) : null,
    rule.decision,
    rule.costCredits,
    rule.cacheTtlSec,
    rule.description
  );
  const saved = db.prepare("SELECT * FROM policies WHERE id = ?").get(id) as Record<string, unknown>;
  return mapPolicy(saved);
}

export function deletePolicy(policyId: string): void {
  getDb().prepare("DELETE FROM policies WHERE id = ?").run(policyId);
}

export function getCachedToolResponse(
  connectorId: string,
  toolName: string,
  args: Record<string, unknown>
): { responseJson: string; costCredits: number } | null {
  const db = getDb();
  const key = computeCacheKey(connectorId, toolName, args);
  const nowEpoch = Math.floor(Date.now() / 1000);

  const row = db
    .prepare("SELECT response_json, cost_credits, expires_at FROM cache_entries WHERE cache_key = ?")
    .get(key) as { response_json: string; cost_credits: number; expires_at: number } | undefined;

  if (!row) return null;
  if (row.expires_at < nowEpoch) {
    db.prepare("DELETE FROM cache_entries WHERE cache_key = ?").run(key);
    return null;
  }

  db.prepare("UPDATE cache_entries SET hit_count = hit_count + 1 WHERE cache_key = ?").run(key);
  return { responseJson: row.response_json, costCredits: row.cost_credits };
}

export function setCachedToolResponse(
  connectorId: string,
  toolName: string,
  args: Record<string, unknown>,
  responseJson: string,
  costCredits: number,
  ttlSec: number
): void {
  if (ttlSec <= 0) return;
  const db = getDb();
  const key = computeCacheKey(connectorId, toolName, args);
  const expiresAt = Math.floor(Date.now() / 1000) + ttlSec;

  db.prepare(`
    INSERT INTO cache_entries (cache_key, connector_id, tool_name, response_json, cost_credits, expires_at, hit_count, created_at)
    VALUES (?, ?, ?, ?, ?, ?, 0, ?)
    ON CONFLICT(cache_key) DO UPDATE SET
      response_json = excluded.response_json,
      expires_at = excluded.expires_at
  `).run(key, connectorId, toolName, responseJson, costCredits, expiresAt, new Date().toISOString());
}

function mapApproval(row: Record<string, unknown>): ApprovalTicket {
  return {
    id: String(row.id),
    authorizationId: String(row.authorization_id),
    traceId: String(row.trace_id),
    agentId: String(row.agent_id),
    agentName: String(row.agent_name),
    connectorId: String(row.connector_id),
    toolName: String(row.tool_name),
    argsJson: String(row.args_json),
    reason: String(row.reason),
    costCredits: Number(row.cost_credits),
    actionDigest: row.action_digest ? String(row.action_digest) : null,
    status: row.status as ApprovalTicket["status"],
    reviewerNote: row.reviewer_note ? String(row.reviewer_note) : null,
    resultJson: row.result_json ? String(row.result_json) : null,
    createdAt: String(row.created_at),
    decidedAt: row.decided_at ? String(row.decided_at) : null,
  };
}

export function createApprovalTicket(input: {
  authorizationId: string;
  traceId: string;
  agentId: string;
  agentName: string;
  connectorId: string;
  toolName: string;
  argsJson: string;
  reason: string;
  costCredits: number;
  actionDigest: string;
}): ApprovalTicket {
  const db = getDb();
  const id = `apr_${Date.now()}_${crypto.randomBytes(3).toString("hex")}`;
  const now = new Date().toISOString();

  db.prepare(`
    INSERT INTO approvals (
      id, authorization_id, trace_id, agent_id, agent_name,
      connector_id, tool_name, args_json, reason, cost_credits,
      action_digest, status, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', ?)
  `).run(
    id,
    input.authorizationId,
    input.traceId,
    input.agentId,
    input.agentName,
    input.connectorId,
    input.toolName,
    input.argsJson,
    input.reason,
    input.costCredits,
    input.actionDigest,
    now
  );

  return getApprovalById(id)!;
}

export function getApprovalById(id: string): ApprovalTicket | null {
  const row = getDb()
    .prepare("SELECT * FROM approvals WHERE id = ?")
    .get(id) as Record<string, unknown> | undefined;
  return row ? mapApproval(row) : null;
}

export function listApprovals(limit = 50): ApprovalTicket[] {
  const rows = getDb()
    .prepare("SELECT * FROM approvals ORDER BY created_at DESC LIMIT ?")
    .all(limit) as Array<Record<string, unknown>>;
  return rows.map(mapApproval);
}

export function claimPendingApprovalTicket(id: string): ApprovalTicket | null {
  const db = getDb();
  db.exec("BEGIN IMMEDIATE TRANSACTION;");
  try {
    const upd = db
      .prepare("UPDATE approvals SET status = 'PROCESSING' WHERE id = ? AND status = 'PENDING'")
      .run(id);
    if (upd.changes !== 1) {
      db.exec("COMMIT;");
      return null;
    }
    const row = db
      .prepare("SELECT * FROM approvals WHERE id = ?")
      .get(id) as Record<string, unknown> | undefined;
    db.exec("COMMIT;");
    return row ? mapApproval(row) : null;
  } catch (err) {
    db.exec("ROLLBACK;");
    throw err;
  }
}

export function revertApprovalTicketToPending(id: string): void {
  getDb()
    .prepare("UPDATE approvals SET status = 'PENDING' WHERE id = ? AND status = 'PROCESSING'")
    .run(id);
}

export function updateApprovalDecision(
  id: string,
  status: "APPROVED" | "REJECTED",
  reviewerNote: string,
  resultJson: string | null
): ApprovalTicket | null {
  const db = getDb();
  const now = new Date().toISOString();
  db.prepare(`
    UPDATE approvals
    SET status = ?, reviewer_note = ?, result_json = ?, decided_at = ?
    WHERE id = ?
  `).run(status, reviewerNote, resultJson, now, id);
  return getApprovalById(id);
}

export function listLedgerEntries(limit = 100): LedgerEntry[] {
  const rows = getDb()
    .prepare("SELECT * FROM audit_ledger ORDER BY seq DESC LIMIT ?")
    .all(limit) as Array<Record<string, unknown>>;

  return rows.map((row) => ({
    seq: Number(row.seq),
    id: String(row.id),
    timestamp: String(row.timestamp),
    traceId: String(row.trace_id),
    authorizationId: String(row.authorization_id),
    agentId: String(row.agent_id),
    agentName: String(row.agent_name),
    connectorId: String(row.connector_id),
    toolName: String(row.tool_name),
    argsSanitizedJson: String(row.args_sanitized_json),
    outcome: row.outcome as LedgerOutcome,
    layer: String(row.layer),
    reason: String(row.reason),
    creditsUsed: Number(row.credits_used),
    creditsSaved: Number(row.credits_saved),
    latencyMs: Number(row.latency_ms),
    policySnapshotJson: String(row.policy_snapshot_json),
    resultHash: String(row.result_hash),
    prevHash: String(row.prev_hash),
    hash: String(row.hash),
  }));
}
