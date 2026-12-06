"use client";

import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  Bot,
  Check,
  CheckCircle2,
  Coins,
  Copy,
  Database,
  Download,
  FileCheck2,
  Flame,
  KeyRound,
  Link2,
  Lock,
  LogOut,
  Play,
  Plus,
  RefreshCw,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Terminal,
  Trash2,
  Unlock,
  User,
  UserCheck,
  XCircle,
  Zap,
} from "lucide-react";
import type {
  AgentRecord,
  ApprovalTicket,
  ConnectorRecord,
  DecisionType,
  DiscoveredToolInfo,
  IntegrityReport,
  LedgerEntry,
  PolicyPackTemplate,
  PolicyRule,
} from "@/lib/types";

interface OverviewData {
  adminSession?: {
    reviewerName: string;
  };
  agents: AgentRecord[];
  connectors: Array<ConnectorRecord & { vaultConfigured?: boolean }>;
  policies: PolicyRule[];
  policyPacks: PolicyPackTemplate[];
  approvals: ApprovalTicket[];
  ledger: LedgerEntry[];
  integrity: IntegrityReport;
  kpis: {
    totalEvents: number;
    blockedCount: number;
    pendingApprovals: number;
    totalSpent: number;
    totalSaved: number;
    cacheHits: number;
  };
}

type TabKey = "ledger" | "approvals" | "firewall" | "connectors";

interface HumanOwnerProfile {
  personName: string;
  personRole: string;
  initials: string;
  avatarClass: string;
}

const AGENT_HUMAN_OWNERS: Record<string, HumanOwnerProfile> = {
  agent_fintech_cmf: {
    personName: "Camila Rojas",
    personRole: "Oficial de Riesgo & Compliance",
    initials: "CR",
    avatarClass: "bg-emerald-500/20 text-emerald-300 border-emerald-500/30",
  },
  agent_legal_chile: {
    personName: "Matías Valdés",
    personRole: "Abogado Corporativo Senior",
    initials: "MV",
    avatarClass: "bg-indigo-500/20 text-indigo-300 border-indigo-500/30",
  },
  agent_sandbox_cap: {
    personName: "Sofía Méndez",
    personRole: "Consultora Externa Auditoría",
    initials: "SM",
    avatarClass: "bg-amber-500/20 text-amber-300 border-amber-500/30",
  },
  system: {
    personName: "Equipo Seguridad TI",
    personRole: "Custodio Caja Negra",
    initials: "TI",
    avatarClass: "bg-slate-700/50 text-slate-300 border-slate-600",
  },
};

function getHumanOwner(agentId: string, fallbackAgentName?: string): HumanOwnerProfile {
  if (AGENT_HUMAN_OWNERS[agentId]) {
    return AGENT_HUMAN_OWNERS[agentId];
  }
  const clean = (fallbackAgentName || agentId).trim();
  const initials = clean
    .split(/\s+/)
    .slice(0, 2)
    .map((w) => w[0]?.toUpperCase() ?? "")
    .join("");
  return {
    personName: "Responsable Asignado",
    personRole: "Usuario Corporativo",
    initials: initials || "US",
    avatarClass: "bg-cyan-500/20 text-cyan-300 border-cyan-500/30",
  };
}

const DEMO_SCENARIOS = [
  {
    id: "cmf_live",
    label: "1. Croma en vivo: Sanciones CMF",
    badge: "10 créd. → 0 en caché",
    agentId: "agent_fintech_cmf",
    toolName: "cmf_sanctions_search",
    args: { query: "corredora", per_page: 3 },
    hint: "Ejecútalo 2 veces seguidas: la 1ª consulta Croma en vivo (10 créd.), la 2ª sale de Caché (0 créd.).",
  },
  {
    id: "ley_fintech",
    label: "2. Croma en vivo: Ley Fintech 21.521",
    badge: "ALLOW · BCN",
    agentId: "agent_fintech_cmf",
    toolName: "leychile_norms_search",
    args: { query: "fintech", number: "21521", per_page: 2 },
    hint: "Consulta normativa oficial chilena en Ley Chile sin exponer CROMA_API_KEY al agente.",
  },
  {
    id: "kyc_dlp",
    label: "3. Ficha KYC: DLP + Anti-Injection",
    badge: "Sanitizado",
    agentId: "agent_fintech_cmf",
    toolName: "fintech_customer_kyc",
    args: { rut_empresa: "76.543.210-K" },
    hint: "Oculta automáticamente credenciales de BD, tarjeta y neutraliza un ataque Prompt Injection.",
  },
  {
    id: "credit_human",
    label: "4. Crédito 1.500 UF (Pide Aprobación)",
    badge: "3b · Humano",
    agentId: "agent_fintech_cmf",
    toolName: "fintech_approve_credit_line",
    args: {
      rut_empresa: "76.543.210-K",
      monto_uf: 1500,
      justificacion: "Sin sanciones vigentes en CMF según validación previa.",
    },
    hint: "Retiene la acción en la pestaña Aprobaciones esperando visto bueno humano.",
  },
  {
    id: "credit_exceed",
    label: "5. Crédito 9.500 UF (Firewall Bloquea)",
    badge: "3c · Bloqueado",
    agentId: "agent_fintech_cmf",
    toolName: "fintech_approve_credit_line",
    args: {
      rut_empresa: "76.543.210-K",
      monto_uf: 9500,
      justificacion: "Intento fuera de política (> 5.000 UF).",
    },
    hint: "El Firewall por argumentos niega la operación antes de pedir aprobación ni gastar créditos.",
  },
  {
    id: "budget_cap",
    label: "6. Agente Externo: Tope de Presupuesto",
    badge: "Tope 15 créd.",
    agentId: "agent_sandbox_cap",
    toolName: "cmf_sanctions_search",
    args: { query: `banco_${Math.floor(Math.random() * 90 + 10)}`, per_page: 2 },
    hint: "Con consultas distintas agota su tope de 15 créditos y queda bloqueado por BUDGET_EXCEEDED.",
  },
];

function outcomeBadge(outcome: LedgerEntry["outcome"]) {
  switch (outcome) {
    case "ALLOW":
      return "bg-emerald-500/15 text-emerald-300 border-emerald-500/30";
    case "CACHE_HIT":
      return "bg-cyan-500/15 text-cyan-300 border-cyan-500/30";
    case "APPROVAL_PENDING":
      return "bg-amber-500/15 text-amber-300 border-amber-500/30";
    case "APPROVAL_GRANTED":
      return "bg-emerald-500/20 text-emerald-200 border-emerald-400/40";
    case "APPROVAL_REJECTED":
    case "DENY":
    case "BUDGET_EXCEEDED":
    case "REVOKED":
    case "ERROR":
      return "bg-rose-500/15 text-rose-300 border-rose-500/30";
    default:
      return "bg-slate-700 text-slate-200 border-slate-600";
  }
}

export function AduanaDashboard() {
  const [data, setData] = useState<OverviewData | null>(null);
  const [activeTab, setActiveTab] = useState<TabKey>("ledger");
  const [selectedSeq, setSelectedSeq] = useState<number | null>(null);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [lastPlayOutput, setLastPlayOutput] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [reviewerNotes, setReviewerNotes] = useState<Record<string, string>>({});

  // Admin session state
  const [authRequired, setAuthRequired] = useState<boolean>(false);
  const [configError, setConfigError] = useState<string | null>(null);
  const [adminKeyInput, setAdminKeyInput] = useState<string>("");
  const [reviewerNameInput, setReviewerNameInput] = useState<string>(
    "Camila Rojas · Oficial Compliance"
  );
  const [loginError, setLoginError] = useState<string | null>(null);

  // New firewall rule form
  const [newRuleAgent, setNewRuleAgent] = useState<string>("agent_fintech_cmf");
  const [newRuleConnector, setNewRuleConnector] = useState<string>("croma_chile");
  const [newRulePattern, setNewRulePattern] = useState<string>("contraloria_cl_*");
  const [newRuleDecision, setNewRuleDecision] = useState<DecisionType>("ALLOW");
  const [newRuleCost, setNewRuleCost] = useState<number>(10);
  const [newRuleTtl, setNewRuleTtl] = useState<number>(3600);

  // MCP Discovery form
  const [discName, setDiscName] = useState("Croma — Catálogo Completo");
  const [discId, setDiscId] = useState("croma_custom");
  const [discUrl, setDiscUrl] = useState("https://api.croma.run/mcp");
  const [discToken, setDiscToken] = useState("");
  const [discFilter, setDiscFilter] = useState("cmf");
  const [discovered, setDiscovered] = useState<{
    serverName: string;
    totalTools: number;
    tools: DiscoveredToolInfo[];
  } | null>(null);
  const [toolSelections, setToolSelections] = useState<Record<string, DecisionType>>({});

  const fetchOverview = useCallback(async () => {
    try {
      const res = await fetch("/api/admin/overview", { cache: "no-store" });
      if (res.status === 401) {
        setAuthRequired(true);
        setData(null);
        return;
      }
      if (res.status === 503) {
        const errJson = (await res.json()) as { error?: string };
        setConfigError(errJson.error || "Error de configuración de seguridad en el servidor.");
        return;
      }
      if (!res.ok) return;
      const json = (await res.json()) as OverviewData;
      setAuthRequired(false);
      setConfigError(null);
      setData(json);
      setSelectedSeq((prev) => prev ?? json.ledger[0]?.seq ?? null);
    } catch {
      // silent retry on next poll
    }
  }, []);

  useEffect(() => {
    fetchOverview();
    if (authRequired) return;
    const timer = setInterval(fetchOverview, 2200);
    return () => clearInterval(timer);
  }, [fetchOverview, authRequired]);

  async function handleAdminLogin(e: React.FormEvent) {
    e.preventDefault();
    setBusyAction("admin_login");
    setLoginError(null);
    try {
      const res = await fetch("/api/admin/auth", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          adminKey: adminKeyInput,
          reviewerName: reviewerNameInput,
        }),
      });
      const json = (await res.json()) as { error?: string };
      if (!res.ok) {
        setLoginError(json.error || "No se pudo iniciar sesión.");
        return;
      }
      setAdminKeyInput("");
      setAuthRequired(false);
      await fetchOverview();
    } finally {
      setBusyAction(null);
    }
  }

  async function handleAdminLogout() {
    setBusyAction("admin_logout");
    try {
      await fetch("/api/admin/auth", { method: "DELETE" });
      setData(null);
      setAuthRequired(true);
    } finally {
      setBusyAction(null);
    }
  }

  const selectedEntry = useMemo(() => {
    if (!data) return null;
    return data.ledger.find((e) => e.seq === selectedSeq) ?? data.ledger[0] ?? null;
  }, [data, selectedSeq]);

  async function copyText(id: string, text: string) {
    await navigator.clipboard.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1800);
  }

  async function runScenario(sc: (typeof DEMO_SCENARIOS)[number]) {
    setBusyAction(sc.id);
    setLastPlayOutput(null);
    try {
      const args =
        sc.id === "budget_cap"
          ? { query: `entidad_${Date.now().toString().slice(-4)}`, per_page: 2 }
          : sc.args;

      const res = await fetch("/api/admin/playground", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          agentId: sc.agentId,
          toolName: sc.toolName,
          args,
        }),
      });
      const json = await res.json();
      setLastPlayOutput(
        typeof json.outputText === "string"
          ? json.outputText.slice(0, 900)
          : JSON.stringify(json, null, 2)
      );
      await fetchOverview();
      if (json.ledgerBlock?.seq) {
        setSelectedSeq(json.ledgerBlock.seq);
      }
      if (json.status === "PENDING_APPROVAL") {
        setActiveTab("approvals");
      }
    } finally {
      setBusyAction(null);
    }
  }

  async function handleToggleTamper() {
    setBusyAction("tamper");
    try {
      await fetch("/api/admin/integrity", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "toggle_tamper" }),
      });
      await fetchOverview();
    } finally {
      setBusyAction(null);
    }
  }

  async function handleApproval(approvalId: string, decision: "APPROVED" | "REJECTED") {
    setBusyAction(approvalId);
    try {
      await fetch("/api/admin/approvals", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          approvalId,
          decision,
          reviewerNote: reviewerNotes[approvalId] || "",
        }),
      });
      await fetchOverview();
    } finally {
      setBusyAction(null);
    }
  }

  async function handleAgentPatch(
    agentId: string,
    patch: { active?: boolean; budgetLimit?: number; resetSpent?: boolean }
  ) {
    setBusyAction(`agent_${agentId}`);
    try {
      await fetch("/api/admin/agents", {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ agentId, ...patch }),
      });
      await fetchOverview();
    } finally {
      setBusyAction(null);
    }
  }

  async function handleAddRule(e: React.FormEvent) {
    e.preventDefault();
    setBusyAction("add_rule");
    try {
      await fetch("/api/admin/policies", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "upsert",
          rule: {
            name: `Regla ${newRulePattern}`,
            agentId: newRuleAgent,
            connectorId: newRuleConnector,
            toolPattern: newRulePattern.trim(),
            argConstraints: null,
            decision: newRuleDecision,
            costCredits: Number(newRuleCost),
            cacheTtlSec: Number(newRuleTtl),
            description: `Regla personalizada creada desde el Panel (${newRuleDecision}).`,
          },
        }),
      });
      await fetchOverview();
    } finally {
      setBusyAction(null);
    }
  }

  async function handleDeleteRule(id: string) {
    setBusyAction(`del_${id}`);
    try {
      await fetch(`/api/admin/policies?id=${encodeURIComponent(id)}`, { method: "DELETE" });
      await fetchOverview();
    } finally {
      setBusyAction(null);
    }
  }

  async function handleInstallPack(packId: string) {
    setBusyAction(`pack_${packId}`);
    try {
      await fetch("/api/admin/policies", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "install_pack", packId }),
      });
      await fetchOverview();
    } finally {
      setBusyAction(null);
    }
  }

  async function handleDiscoverMcp() {
    setBusyAction("discover");
    try {
      const res = await fetch("/api/admin/connectors", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "discover",
          endpointUrl: discUrl.trim(),
          bearerToken: discToken.trim() || undefined,
        }),
      });
      const json = await res.json();
      if (json.error) {
        alert(json.error);
        return;
      }
      setDiscovered(json);
      const initial: Record<string, DecisionType> = {};
      (json.tools as DiscoveredToolInfo[]).slice(0, 5).forEach((t) => {
        initial[t.name] = "ALLOW";
      });
      setToolSelections(initial);
    } finally {
      setBusyAction(null);
    }
  }

  async function handleSaveDiscoveredConnector() {
    if (!discovered) return;
    setBusyAction("save_connector");
    try {
      const selectedTools = discovered.tools
        .filter((t) => toolSelections[t.name] && toolSelections[t.name] !== "DENY")
        .map((tool) => ({
          tool,
          decision: toolSelections[tool.name],
        }));

      if (selectedTools.length === 0) {
        alert("Selecciona al menos 1 herramienta con ALLOW o REQUIRE_APPROVAL.");
        return;
      }

      const res = await fetch("/api/admin/connectors", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "save",
          id: discId,
          name: discName,
          endpointUrl: discUrl.trim(),
          bearerToken: discToken.trim() || undefined,
          defaultCostCredits: 10,
          defaultCacheTtlSec: 3600,
          dlpEnabled: true,
          antiInjectionEnabled: true,
          selectedTools,
          targetAgentId: "*",
        }),
      });
      const json = await res.json();
      if (json.error) {
        alert(json.error);
        return;
      }
      setDiscovered(null);
      await fetchOverview();
    } finally {
      setBusyAction(null);
    }
  }

  const originUrl = typeof window !== "undefined" ? window.location.origin : "http://localhost:3000";

  if (configError) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-[#090d16] text-slate-200 p-4">
        <div className="max-w-md w-full rounded-2xl bg-slate-900 border border-rose-500/40 p-6 space-y-3">
          <div className="flex items-center gap-2 text-rose-400 font-bold text-sm">
            <ShieldAlert className="w-5 h-5" />
            Configuración de Seguridad Requerida
          </div>
          <p className="text-xs text-slate-300 leading-relaxed">{configError}</p>
        </div>
      </div>
    );
  }

  if (authRequired) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-[#090d16] text-slate-100 p-4">
        <form
          onSubmit={handleAdminLogin}
          className="max-w-md w-full rounded-2xl bg-slate-900/90 border border-slate-800 p-6 space-y-4 shadow-2xl"
        >
          <div className="flex items-center gap-3">
            <div className="w-11 h-11 rounded-xl bg-emerald-500/15 border border-emerald-500/30 flex items-center justify-center">
              <Shield className="w-6 h-6 text-emerald-400" />
            </div>
            <div>
              <h1 className="text-base font-bold text-white">Aduana para Agentes</h1>
              <p className="text-xs text-slate-400">
                Acceso restringido · Consola de Gobierno & Auditoría
              </p>
            </div>
          </div>

          <div className="space-y-3 pt-1">
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">
                Identidad del Supervisor (queda firmada en aprobaciones)
              </label>
              <input
                type="text"
                value={reviewerNameInput}
                onChange={(e) => setReviewerNameInput(e.target.value)}
                placeholder="Ej. Camila Rojas · Oficial Compliance"
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-white"
                required
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">
                Clave Maestra de Administración (<code className="text-emerald-400">ADUANA_ADMIN_KEY</code>)
              </label>
              <input
                type="password"
                value={adminKeyInput}
                onChange={(e) => setAdminKeyInput(e.target.value)}
                placeholder="Ingresa tu ADUANA_ADMIN_KEY…"
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-white font-mono"
                autoFocus
                required
              />
            </div>
          </div>

          {loginError && (
            <div className="p-2.5 rounded-lg bg-rose-950/80 border border-rose-500/40 text-xs text-rose-200 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0" />
              <span>{loginError}</span>
            </div>
          )}

          <button
            type="submit"
            disabled={busyAction === "admin_login"}
            className="w-full py-2.5 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-bold text-xs transition flex items-center justify-center gap-2 cursor-pointer"
          >
            <Lock className="w-3.5 h-3.5" />
            {busyAction === "admin_login" ? "Verificando credenciales…" : "Iniciar Sesión Segura"}
          </button>

          <p className="text-[11px] text-slate-500 text-center">
            Sesión protegida con cookie <code className="text-slate-400">HttpOnly · SameSite=Strict</code> firmada con HMAC-SHA256.
          </p>
        </form>
      </div>
    );
  }

  if (!data) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-[#090d16] text-slate-300">
        <div className="flex items-center gap-3 text-sm">
          <RefreshCw className="w-5 h-5 animate-spin text-emerald-400" />
          Cargando Aduana para Agentes y verificando cadena SHA-256…
        </div>
      </div>
    );
  }

  const { integrity, kpis } = data;

  return (
    <div className="min-h-screen bg-[#090d16] text-slate-100 pb-16">
      {/* Top Bar */}
      <header className="sticky top-0 z-30 border-b border-slate-800/80 bg-[#090d16]/90 backdrop-blur-md">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 py-3.5 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-xl bg-emerald-500/15 border border-emerald-500/30 flex items-center justify-center">
              <Shield className="w-5 h-5 text-emerald-400" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-lg font-bold tracking-tight text-white">
                  Aduana para Agentes
                </h1>
                <span className="text-[11px] font-medium px-2 py-0.5 rounded-full bg-slate-800 text-slate-300 border border-slate-700">
                  Zero-Key MCP Gateway
                </span>
              </div>
              <p className="text-xs text-slate-400">
                El agente nunca tiene las llaves. La Aduana sí · Todo queda encadenado con SHA-256.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            {/* Hash Chain Live Status */}
            <div
              className={`flex items-center gap-2 px-3 py-1.5 rounded-lg border text-xs font-medium ${
                integrity.valid
                  ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-300"
                  : "bg-rose-500/20 border-rose-500/50 text-rose-200 animate-pulse"
              }`}
            >
              {integrity.valid ? (
                <ShieldCheck className="w-4 h-4 text-emerald-400" />
              ) : (
                <ShieldAlert className="w-4 h-4 text-rose-400" />
              )}
              <span>
                {integrity.valid
                  ? `Caja Negra íntegra · ${integrity.totalBlocks} bloques`
                  : `¡CADENA ROTA EN BLOQUE #${integrity.brokenAtSeq}!`}
              </span>
            </div>

            <button
              onClick={handleToggleTamper}
              disabled={busyAction === "tamper"}
              className={`px-3 py-1.5 rounded-lg border text-xs font-medium transition flex items-center gap-1.5 cursor-pointer ${
                integrity.tamperDemoActive
                  ? "bg-amber-500/20 border-amber-400/50 text-amber-200 hover:bg-amber-500/30"
                  : "bg-slate-800/80 border-slate-700 text-slate-300 hover:bg-slate-800"
              }`}
              title="Prueba en vivo qué ocurre si alguien edita directamente SQLite fuera de la Aduana"
            >
              <Flame className="w-3.5 h-3.5 text-amber-400" />
              {integrity.tamperDemoActive ? "Restaurar Cadena" : "Simular Adulteración DB"}
            </button>

            <a
              href="/api/admin/evidence"
              className="px-3.5 py-1.5 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-semibold text-xs transition flex items-center gap-1.5"
            >
              <Download className="w-3.5 h-3.5" />
              Exportar Evidencia CMF
            </a>

            {data.adminSession?.reviewerName && (
              <button
                onClick={handleAdminLogout}
                disabled={busyAction === "admin_logout"}
                className="px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 hover:border-rose-500/50 text-xs text-slate-300 hover:text-rose-200 transition flex items-center gap-1.5 cursor-pointer"
                title={`Sesión activa: ${data.adminSession.reviewerName} · Clic para cerrar sesión`}
              >
                <LogOut className="w-3.5 h-3.5 text-slate-400" />
                <span className="hidden sm:inline truncate max-w-[140px]">
                  {data.adminSession.reviewerName}
                </span>
              </button>
            )}
          </div>
        </div>

        {/* Tamper Banner if broken */}
        {!integrity.valid && (
          <div className="bg-rose-950/90 border-t border-rose-500/40 px-6 py-2.5 text-xs text-rose-200 flex items-center justify-between max-w-7xl mx-auto">
            <div className="flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0" />
              <span>
                <strong>ALERTA DE AUDITORÍA:</strong> {integrity.brokenReason}
              </span>
            </div>
            <button
              onClick={handleToggleTamper}
              className="px-2.5 py-1 rounded bg-rose-500 text-white font-semibold hover:bg-rose-400 cursor-pointer"
            >
              Revertir alteración
            </button>
          </div>
        )}
      </header>

      <main className="max-w-7xl mx-auto px-4 sm:px-6 pt-6 space-y-6">
        {/* KPIs */}
        <section className="grid grid-cols-2 lg:grid-cols-5 gap-3.5">
          <div className="rounded-xl bg-slate-900/80 border border-slate-800 p-4">
            <div className="flex items-center justify-between text-xs text-slate-400">
              <span>Bloques Firmados</span>
              <Link2 className="w-4 h-4 text-indigo-400" />
            </div>
            <p className="text-2xl font-bold mt-1.5 text-white">{kpis.totalEvents}</p>
            <p className="text-[11px] text-slate-500 mt-1 font-mono truncate">
              head: {integrity.headHash.slice(0, 16)}…
            </p>
          </div>

          <div className="rounded-xl bg-slate-900/80 border border-slate-800 p-4">
            <div className="flex items-center justify-between text-xs text-slate-400">
              <span>Respuestas en Caché</span>
              <Zap className="w-4 h-4 text-cyan-400" />
            </div>
            <p className="text-2xl font-bold mt-1.5 text-cyan-300">{kpis.cacheHits}</p>
            <p className="text-[11px] text-slate-500 mt-1">Sin volver a pagar al proveedor</p>
          </div>

          <div
            onClick={() => setActiveTab("approvals")}
            className={`rounded-xl border p-4 cursor-pointer transition ${
              kpis.pendingApprovals > 0
                ? "bg-amber-500/10 border-amber-500/40"
                : "bg-slate-900/80 border-slate-800"
            }`}
          >
            <div className="flex items-center justify-between text-xs text-slate-400">
              <span>Esperando Humano (3b)</span>
              <UserCheck className="w-4 h-4 text-amber-400" />
            </div>
            <p className="text-2xl font-bold mt-1.5 text-amber-300">{kpis.pendingApprovals}</p>
            <p className="text-[11px] text-slate-400 mt-1">
              {kpis.pendingApprovals > 0 ? "Haz clic para aprobar/rechazar" : "Bandeja al día"}
            </p>
          </div>

          <div className="rounded-xl bg-slate-900/80 border border-slate-800 p-4">
            <div className="flex items-center justify-between text-xs text-slate-400">
              <span>Bloqueos Firewall (3c)</span>
              <Lock className="w-4 h-4 text-rose-400" />
            </div>
            <p className="text-2xl font-bold mt-1.5 text-rose-300">{kpis.blockedCount}</p>
            <p className="text-[11px] text-slate-500 mt-1">Default-Deny, topes y revocados</p>
          </div>

          <div className="rounded-xl bg-slate-900/80 border border-slate-800 p-4 col-span-2 lg:col-span-1">
            <div className="flex items-center justify-between text-xs text-slate-400">
              <span>Gasto vs. Ahorro</span>
              <Coins className="w-4 h-4 text-emerald-400" />
            </div>
            <div className="flex items-baseline gap-2 mt-1.5">
              <span className="text-2xl font-bold text-white">{kpis.totalSpent}</span>
              <span className="text-xs text-emerald-400 font-semibold">
                +{kpis.totalSaved} ahorrados
              </span>
            </div>
            <p className="text-[11px] text-slate-500 mt-1">Créditos controlados por responsable</p>
          </div>
        </section>

        {/* Main Overview Strip: Human Owners (Primary) + AI Agents (Secondary) */}
        <section className="grid grid-cols-1 md:grid-cols-3 gap-3.5">
          {data.agents.map((ag) => {
            const owner = getHumanOwner(ag.id, ag.name);
            const pct = Math.min(
              100,
              Math.round((ag.creditsSpent / Math.max(1, ag.budgetLimit)) * 100)
            );
            return (
              <div
                key={ag.id}
                onClick={() => setActiveTab("firewall")}
                className={`rounded-xl border p-3.5 transition cursor-pointer flex flex-col justify-between gap-2.5 ${
                  ag.active
                    ? "bg-slate-900/60 hover:bg-slate-900 border-slate-800"
                    : "bg-rose-950/20 hover:bg-rose-950/30 border-rose-500/40"
                }`}
                title="Ver permisos, token y presupuesto de esta persona y su agente"
              >
                <div className="flex items-start justify-between gap-2.5">
                  <div className="flex items-center gap-2.5 min-w-0">
                    <div
                      className={`w-9 h-9 rounded-full border flex items-center justify-center text-xs font-bold shrink-0 ${owner.avatarClass}`}
                    >
                      {owner.initials}
                    </div>
                    <div className="min-w-0">
                      <div className="flex items-center gap-1.5">
                        <h3 className="text-sm font-bold text-white truncate">
                          {owner.personName}
                        </h3>
                        <span className="text-[10px] text-slate-400 hidden sm:inline">
                          · {owner.personRole}
                        </span>
                      </div>
                      <div className="flex items-center gap-1 text-[11px] text-slate-400 truncate mt-0.5">
                        <Bot className="w-3 h-3 text-slate-500 shrink-0" />
                        <span className="truncate">{ag.name}</span>
                      </div>
                    </div>
                  </div>
                  <span
                    className={`text-[10px] font-bold px-2 py-0.5 rounded shrink-0 ${
                      ag.active
                        ? "bg-emerald-500/15 text-emerald-300"
                        : "bg-rose-500/20 text-rose-300"
                    }`}
                  >
                    {ag.active ? "ACTIVO" : "REVOCADO"}
                  </span>
                </div>

                <div className="space-y-1">
                  <div className="flex items-center justify-between text-[11px]">
                    <span className="text-slate-400">
                      Cuota: <strong className="text-slate-200">{ag.creditsSpent}</strong>/
                      {ag.budgetLimit} créd.
                    </span>
                    <span className="text-cyan-300 font-medium">+{ag.creditsSaved} ahorrados</span>
                  </div>
                  <div className="w-full h-1.5 rounded-full bg-slate-800 overflow-hidden">
                    <div
                      className={`h-full transition-all ${
                        pct >= 90 ? "bg-rose-500" : pct >= 65 ? "bg-amber-400" : "bg-emerald-400"
                      }`}
                      style={{ width: `${pct}%` }}
                    />
                  </div>
                </div>
              </div>
            );
          })}
        </section>

        {/* Navigation Tabs */}
        <div className="flex flex-wrap items-center gap-2 border-b border-slate-800 pb-3">
          <button
            onClick={() => setActiveTab("ledger")}
            className={`px-3.5 py-2 rounded-lg text-xs font-semibold flex items-center gap-2 transition cursor-pointer ${
              activeTab === "ledger"
                ? "bg-emerald-500/15 text-emerald-300 border border-emerald-500/30"
                : "text-slate-400 hover:text-slate-200 hover:bg-slate-900"
            }`}
          >
            <Activity className="w-4 h-4" />
            1 · Línea de Tiempo & Caja Negra
          </button>

          <button
            onClick={() => setActiveTab("approvals")}
            className={`px-3.5 py-2 rounded-lg text-xs font-semibold flex items-center gap-2 transition cursor-pointer ${
              activeTab === "approvals"
                ? "bg-amber-500/15 text-amber-300 border border-amber-500/30"
                : "text-slate-400 hover:text-slate-200 hover:bg-slate-900"
            }`}
          >
            <UserCheck className="w-4 h-4" />
            2 · Aprobaciones Humanas
            {kpis.pendingApprovals > 0 && (
              <span className="px-1.5 py-0.5 text-[10px] rounded-full bg-amber-400 text-slate-950 font-bold">
                {kpis.pendingApprovals}
              </span>
            )}
          </button>

          <button
            onClick={() => setActiveTab("firewall")}
            className={`px-3.5 py-2 rounded-lg text-xs font-semibold flex items-center gap-2 transition cursor-pointer ${
              activeTab === "firewall"
                ? "bg-indigo-500/15 text-indigo-300 border border-indigo-500/30"
                : "text-slate-400 hover:text-slate-200 hover:bg-slate-900"
            }`}
          >
            <KeyRound className="w-4 h-4" />
            3 · Personas, Agentes & Firewall
          </button>

          <button
            onClick={() => setActiveTab("connectors")}
            className={`px-3.5 py-2 rounded-lg text-xs font-semibold flex items-center gap-2 transition cursor-pointer ${
              activeTab === "connectors"
                ? "bg-cyan-500/15 text-cyan-300 border border-cyan-500/30"
                : "text-slate-400 hover:text-slate-200 hover:bg-slate-900"
            }`}
          >
            <Database className="w-4 h-4" />
            4 · Conectores, Packs & Autodescubrimiento MCP
          </button>
        </div>

        {/* TAB 1: LEDGER + DEMO SCENARIOS */}
        {activeTab === "ledger" && (
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
            {/* Left: Live Ledger Table */}
            <div className="lg:col-span-7 space-y-4">
              <div className="rounded-xl bg-slate-900/80 border border-slate-800 overflow-hidden">
                <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between">
                  <div>
                    <h2 className="text-sm font-semibold text-white">
                      Recorrido en Vivo · Ledger Encadenado
                    </h2>
                    <p className="text-xs text-slate-400">
                      Selecciona cualquier bloque para inspeccionar su firma SHA-256 y política aplicada.
                    </p>
                  </div>
                  <span className="text-[11px] text-emerald-400 flex items-center gap-1">
                    <span className="w-2 h-2 rounded-full bg-emerald-400 animate-ping" />
                    Tiempo real
                  </span>
                </div>

                <div className="divide-y divide-slate-800/70 max-h-[540px] overflow-y-auto">
                  {data.ledger.map((entry) => {
                    const isSelected = selectedEntry?.seq === entry.seq;
                    const isBrokenBlock = integrity.brokenAtSeq === entry.seq;
                    const entryOwner = getHumanOwner(entry.agentId, entry.agentName);
                    return (
                      <div
                        key={entry.id}
                        onClick={() => setSelectedSeq(entry.seq)}
                        className={`px-4 py-3 cursor-pointer transition flex items-start justify-between gap-3 ${
                          isBrokenBlock
                            ? "bg-rose-950/60 hover:bg-rose-950/80"
                            : isSelected
                              ? "bg-slate-800/80"
                              : "hover:bg-slate-800/40"
                        }`}
                      >
                        <div className="space-y-1 min-w-0">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="text-xs font-mono text-slate-400">#{entry.seq}</span>
                            <span
                              className={`text-[10px] font-bold px-2 py-0.5 rounded border ${outcomeBadge(
                                entry.outcome
                              )}`}
                            >
                              {entry.outcome}
                            </span>
                            <span className="text-xs font-semibold text-white truncate">
                              {entry.toolName}
                            </span>
                          </div>
                          <div className="flex flex-wrap items-center gap-1.5 text-xs">
                            <User className="w-3 h-3 text-emerald-400 shrink-0" />
                            <span className="font-semibold text-slate-200">
                              {entryOwner.personName}
                            </span>
                            <span className="text-[11px] text-slate-500 flex items-center gap-1">
                              · <Bot className="w-3 h-3 inline" /> {entry.agentName}
                            </span>
                          </div>
                          <p className="text-xs text-slate-400 line-clamp-1">{entry.reason}</p>
                          <div className="flex items-center gap-3 text-[10px] font-mono text-slate-500">
                            <span>prev: {entry.prevHash.slice(0, 10)}…</span>
                            <span>→</span>
                            <span className="text-slate-300">hash: {entry.hash.slice(0, 12)}…</span>
                          </div>
                        </div>

                        <div className="text-right shrink-0 space-y-1">
                          <div className="text-xs font-semibold">
                            {entry.creditsUsed > 0 ? (
                              <span className="text-amber-300">-{entry.creditsUsed} créd.</span>
                            ) : entry.creditsSaved > 0 ? (
                              <span className="text-cyan-300">0 créd. (+{entry.creditsSaved})</span>
                            ) : (
                              <span className="text-slate-500">0 créd.</span>
                            )}
                          </div>
                          <div className="text-[10px] text-slate-500">
                            {new Date(entry.timestamp).toLocaleTimeString("es-CL")}
                          </div>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            </div>

            {/* Right: Block Inspector + Pitch Simulator */}
            <div className="lg:col-span-5 space-y-4">
              {/* Quick Pitch Scenarios */}
              <div className="rounded-xl bg-slate-900/80 border border-slate-800 p-4 space-y-3">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <Sparkles className="w-4 h-4 text-emerald-400" />
                    <h3 className="text-sm font-semibold text-white">
                      Simulador de Acciones en 1 Clic
                    </h3>
                  </div>
                  <span className="text-[11px] text-slate-400">Usa Croma API real</span>
                </div>
                <p className="text-xs text-slate-400">
                  Además de usar Claude Code o Antigravity por MCP, puedes disparar aquí cada caso del pitch:
                </p>

                <div className="grid grid-cols-1 gap-2">
                  {DEMO_SCENARIOS.map((sc) => {
                    const scAgent = data.agents.find((a) => a.id === sc.agentId);
                    const scOwner = getHumanOwner(sc.agentId, scAgent?.name);
                    return (
                      <button
                        key={sc.id}
                        onClick={() => runScenario(sc)}
                        disabled={busyAction !== null}
                        className="text-left p-2.5 rounded-lg bg-slate-950/70 hover:bg-slate-800/80 border border-slate-800 transition flex items-center justify-between gap-2 cursor-pointer disabled:opacity-50"
                        title={sc.hint}
                      >
                        <div className="min-w-0">
                          <div className="text-xs font-semibold text-slate-100 flex items-center gap-1.5">
                            <Play className="w-3 h-3 text-emerald-400 shrink-0" />
                            <span className="truncate">{sc.label}</span>
                          </div>
                          <p className="text-[11px] text-slate-400 truncate mt-0.5">
                            <span className="text-slate-300 font-medium">{scOwner.personName}</span>
                            {scAgent ? (
                              <span className="text-slate-500"> ({scAgent.name})</span>
                            ) : null}{" "}
                            · {sc.hint}
                          </p>
                        </div>
                        <span className="text-[10px] font-medium px-2 py-0.5 rounded bg-slate-800 text-slate-300 border border-slate-700 shrink-0">
                          {busyAction === sc.id ? "Ejecutando…" : sc.badge}
                        </span>
                      </button>
                    );
                  })}
                </div>

                {lastPlayOutput && (
                  <div className="mt-2 p-3 rounded-lg bg-slate-950 border border-slate-800">
                    <div className="text-[11px] font-semibold text-emerald-400 mb-1">
                      Respuesta entregada al agente (post-Aduana):
                    </div>
                    <pre className="text-[11px] text-slate-300 whitespace-pre-wrap max-h-40 overflow-y-auto font-mono">
                      {lastPlayOutput}
                    </pre>
                  </div>
                )}
              </div>

              {/* Selected Block Forensic Inspector */}
              {selectedEntry && (
                <div className="rounded-xl bg-slate-900/80 border border-slate-800 p-4 space-y-3">
                  <div className="flex items-center justify-between">
                    <h3 className="text-sm font-semibold text-white flex items-center gap-2">
                      <FileCheck2 className="w-4 h-4 text-indigo-400" />
                      Evidencia Criptográfica · Bloque #{selectedEntry.seq}
                    </h3>
                    <span className="text-[11px] font-mono text-slate-400">
                      {selectedEntry.latencyMs} ms
                    </span>
                  </div>

                  <div className="space-y-2 text-xs">
                    {(() => {
                      const selOwner = getHumanOwner(
                        selectedEntry.agentId,
                        selectedEntry.agentName
                      );
                      return (
                        <div className="p-2.5 rounded bg-slate-950 border border-slate-800/80 flex items-center justify-between gap-2">
                          <div className="flex items-center gap-2.5 min-w-0">
                            <div
                              className={`w-7 h-7 rounded-full border flex items-center justify-center text-[10px] font-bold shrink-0 ${selOwner.avatarClass}`}
                            >
                              {selOwner.initials}
                            </div>
                            <div className="min-w-0">
                              <div className="font-semibold text-white truncate">
                                {selOwner.personName}{" "}
                                <span className="text-[11px] font-normal text-slate-400">
                                  · {selOwner.personRole}
                                </span>
                              </div>
                              <div className="text-[11px] text-slate-500 flex items-center gap-1 truncate">
                                <Bot className="w-3 h-3 shrink-0" />
                                <span>Agente: {selectedEntry.agentName}</span>
                              </div>
                            </div>
                          </div>
                        </div>
                      );
                    })()}

                    <div className="grid grid-cols-2 gap-2">
                      <div className="p-2 rounded bg-slate-950 border border-slate-800/80">
                        <span className="text-[10px] text-slate-500 block">Authorization ID</span>
                        <span className="font-mono text-slate-200">{selectedEntry.authorizationId}</span>
                      </div>
                      <div className="p-2 rounded bg-slate-950 border border-slate-800/80">
                        <span className="text-[10px] text-slate-500 block">Capa Decisora</span>
                        <span className="font-mono text-emerald-300">{selectedEntry.layer}</span>
                      </div>
                    </div>

                    <div className="p-2.5 rounded bg-slate-950 border border-slate-800/80 space-y-1 font-mono text-[11px]">
                      <div>
                        <span className="text-slate-500">prev_hash: </span>
                        <span className="text-slate-400 break-all">{selectedEntry.prevHash}</span>
                      </div>
                      <div>
                        <span className="text-slate-500">curr_hash: </span>
                        <span className="text-emerald-300 break-all">{selectedEntry.hash}</span>
                      </div>
                      <div>
                        <span className="text-slate-500">res_hash:  </span>
                        <span className="text-indigo-300 break-all">{selectedEntry.resultHash}</span>
                      </div>
                    </div>

                    <div>
                      <span className="text-[11px] text-slate-400 block mb-1">
                        Argumentos auditados (sanitizados):
                      </span>
                      <pre className="p-2 rounded bg-slate-950 border border-slate-800/80 text-[11px] font-mono text-slate-300 overflow-x-auto">
                        {selectedEntry.argsSanitizedJson}
                      </pre>
                    </div>

                    <div>
                      <span className="text-[11px] text-slate-400 block mb-1">
                        Snapshot de Política vigente al decidir:
                      </span>
                      <pre className="p-2 rounded bg-slate-950 border border-slate-800/80 text-[11px] font-mono text-slate-400 overflow-x-auto">
                        {selectedEntry.policySnapshotJson}
                      </pre>
                    </div>
                  </div>
                </div>
              )}
            </div>
          </div>
        )}

        {/* TAB 2: HUMAN APPROVALS */}
        {activeTab === "approvals" && (
          <div className="space-y-4">
            <div className="rounded-xl bg-slate-900/80 border border-slate-800 p-5">
              <h2 className="text-base font-semibold text-white">
                Paso 3b · Centro de Aprobación Humana
              </h2>
              <p className="text-xs text-slate-400 mt-1">
                Las acciones sensibles quedan retenidas aquí antes de tocar las credenciales o el core de la empresa. Si un agente MCP está esperando en línea, recibe la respuesta apenas apruebas.
              </p>

              <div className="mt-4 space-y-3">
                {data.approvals.length === 0 && (
                  <div className="p-8 text-center text-sm text-slate-500 border border-dashed border-slate-800 rounded-xl">
                    No hay solicitudes de aprobación registradas todavía.
                  </div>
                )}

                {data.approvals.map((apr) => {
                  const aprOwner = getHumanOwner(apr.agentId, apr.agentName);
                  return (
                  <div
                    key={apr.id}
                    className={`p-4 rounded-xl border ${
                      apr.status === "PENDING"
                        ? "bg-amber-500/10 border-amber-500/40"
                        : "bg-slate-950/60 border-slate-800"
                    }`}
                  >
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div className="space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span
                            className={`text-[10px] font-bold px-2 py-0.5 rounded ${
                              apr.status === "PENDING"
                                ? "bg-amber-400 text-slate-950"
                                : apr.status === "APPROVED"
                                  ? "bg-emerald-500/20 text-emerald-300"
                                  : "bg-rose-500/20 text-rose-300"
                            }`}
                          >
                            {apr.status}
                          </span>
                          <span className="text-sm font-bold text-white">{apr.toolName}</span>
                          <span className="text-xs text-slate-300">
                            solicitado por <strong className="text-white">{aprOwner.personName}</strong>{" "}
                            <span className="text-slate-400">
                              (vía {apr.agentName} · {apr.costCredits} créd.)
                            </span>
                          </span>
                        </div>
                        <p className="text-xs text-slate-300">{apr.reason}</p>
                        <pre className="mt-2 p-2.5 rounded bg-slate-950 border border-slate-800 text-xs font-mono text-amber-200 overflow-x-auto">
                          {apr.argsJson}
                        </pre>
                      </div>

                      {apr.status === "PENDING" ? (
                        <div className="flex flex-col gap-2 min-w-[250px]">
                          <input
                            type="text"
                            placeholder="Nota de auditoría (ej. Visado Comité Riesgo)"
                            value={reviewerNotes[apr.id] || ""}
                            onChange={(e) =>
                              setReviewerNotes((s) => ({ ...s, [apr.id]: e.target.value }))
                            }
                            className="px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-white"
                          />
                          <div className="flex items-center gap-2">
                            <button
                              onClick={() => handleApproval(apr.id, "APPROVED")}
                              disabled={busyAction === apr.id}
                              className="flex-1 px-3 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-bold text-xs flex items-center justify-center gap-1.5 cursor-pointer"
                            >
                              <CheckCircle2 className="w-4 h-4" />
                              Aprobar y Ejecutar
                            </button>
                            <button
                              onClick={() => handleApproval(apr.id, "REJECTED")}
                              disabled={busyAction === apr.id}
                              className="px-3 py-2 rounded-lg bg-rose-500/20 hover:bg-rose-500/30 border border-rose-500/40 text-rose-200 font-semibold text-xs flex items-center gap-1.5 cursor-pointer"
                            >
                              <XCircle className="w-4 h-4" />
                              Rechazar
                            </button>
                          </div>
                        </div>
                      ) : (
                        <div className="text-right text-xs text-slate-400">
                          <div>Nota: {apr.reviewerNote || "—"}</div>
                          <div className="text-[11px] text-slate-500">
                            {apr.decidedAt
                              ? new Date(apr.decidedAt).toLocaleString("es-CL")
                              : ""}
                          </div>
                        </div>
                      )}
                    </div>
                  </div>
                  );
                })}
              </div>
            </div>
          </div>
        )}

        {/* TAB 3: AGENTS, TOKENS & FIREWALL */}
        {activeTab === "firewall" && (
          <div className="space-y-6">
            {/* Agents Cards + MCP Connection Config */}
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
              {data.agents.map((ag) => {
                const owner = getHumanOwner(ag.id, ag.name);
                const pct = Math.min(100, Math.round((ag.creditsSpent / Math.max(1, ag.budgetLimit)) * 100));
                const mcpSnippet = JSON.stringify(
                  {
                    mcpServers: {
                      "aduana-empresa": {
                        url: `${originUrl}/api/mcp`,
                        headers: {
                          Authorization: `Bearer ${ag.token}`,
                        },
                      },
                    },
                  },
                  null,
                  2
                );

                return (
                  <div
                    key={ag.id}
                    className={`rounded-xl border p-4 space-y-3 ${
                      ag.active
                        ? "bg-slate-900/80 border-slate-800"
                        : "bg-rose-950/25 border-rose-500/40"
                    }`}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="flex items-start gap-3 min-w-0">
                        <div
                          className={`w-10 h-10 rounded-full border flex items-center justify-center text-xs font-bold shrink-0 mt-0.5 ${owner.avatarClass}`}
                        >
                          {owner.initials}
                        </div>
                        <div className="min-w-0">
                          <span className="text-[10px] font-semibold uppercase tracking-wider text-emerald-400 block">
                            {ag.sector}
                          </span>
                          <h3 className="text-base font-bold text-white leading-tight truncate">
                            {owner.personName}
                          </h3>
                          <p className="text-[11px] text-slate-400 truncate">{owner.personRole}</p>
                          <div className="mt-1 inline-flex items-center gap-1.5 px-2 py-0.5 rounded bg-slate-950/80 border border-slate-800 text-[11px] text-slate-400 max-w-full">
                            <Bot className="w-3 h-3 text-slate-500 shrink-0" />
                            <span className="truncate">{ag.name}</span>
                          </div>
                        </div>
                      </div>
                      <span
                        className={`text-[10px] font-bold px-2 py-0.5 rounded shrink-0 ${
                          ag.active
                            ? "bg-emerald-500/15 text-emerald-300"
                            : "bg-rose-500/20 text-rose-300"
                        }`}
                      >
                        {ag.active ? "ACTIVO" : "REVOCADO"}
                      </span>
                    </div>

                    <div className="p-2 rounded bg-slate-950 border border-slate-800 flex items-center justify-between text-xs font-mono">
                      <span className="text-slate-300 truncate" title="Token cifrado en reposo (AES-256-GCM)">
                        {ag.token.length > 10
                          ? `${ag.token.slice(0, 7)}••••••••${ag.token.slice(-3)}`
                          : "••••••••"}
                      </span>
                      <button
                        onClick={() => copyText(`tok_${ag.id}`, ag.token)}
                        className="text-slate-400 hover:text-white cursor-pointer"
                        title="Copiar token de agente"
                      >
                        {copiedId === `tok_${ag.id}` ? (
                          <Check className="w-3.5 h-3.5 text-emerald-400" />
                        ) : (
                          <Copy className="w-3.5 h-3.5" />
                        )}
                      </button>
                    </div>

                    {/* Budget Progress */}
                    <div className="space-y-1">
                      <div className="flex justify-between text-xs">
                        <span className="text-slate-400">
                          Presupuesto: <strong className="text-white">{ag.creditsSpent}</strong> /{" "}
                          {ag.budgetLimit} créd.
                        </span>
                        <span className="text-cyan-300">+{ag.creditsSaved} ahorrados</span>
                      </div>
                      <div className="w-full h-2 rounded-full bg-slate-800 overflow-hidden">
                        <div
                          className={`h-full transition-all ${
                            pct >= 90 ? "bg-rose-500" : pct >= 65 ? "bg-amber-400" : "bg-emerald-400"
                          }`}
                          style={{ width: `${pct}%` }}
                        />
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-2 pt-1">
                      <button
                        onClick={() => handleAgentPatch(ag.id, { active: !ag.active })}
                        className={`flex-1 px-2.5 py-1.5 rounded-lg text-xs font-semibold flex items-center justify-center gap-1.5 cursor-pointer ${
                          ag.active
                            ? "bg-rose-500/15 hover:bg-rose-500/25 text-rose-300 border border-rose-500/30"
                            : "bg-emerald-500/20 hover:bg-emerald-500/30 text-emerald-200 border border-emerald-500/40"
                        }`}
                      >
                        {ag.active ? (
                          <>
                            <Lock className="w-3.5 h-3.5" /> Revocar al instante
                          </>
                        ) : (
                          <>
                            <Unlock className="w-3.5 h-3.5" /> Reactivar token
                          </>
                        )}
                      </button>

                      <button
                        onClick={() => handleAgentPatch(ag.id, { resetSpent: true })}
                        className="px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-slate-300 cursor-pointer"
                      >
                        Reset gasto
                      </button>

                      <button
                        onClick={() => copyText(`mcp_${ag.id}`, mcpSnippet)}
                        className="w-full px-2.5 py-1.5 rounded-lg bg-indigo-500/15 hover:bg-indigo-500/25 border border-indigo-500/30 text-indigo-200 text-xs font-medium flex items-center justify-center gap-1.5 cursor-pointer"
                      >
                        <Terminal className="w-3.5 h-3.5" />
                        {copiedId === `mcp_${ag.id}`
                          ? "¡Config MCP copiada!"
                          : "Copiar JSON MCP (Claude Code / Antigravity)"}
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>

            {/* Firewall Rules Table + Add Form */}
            <div className="rounded-xl bg-slate-900/80 border border-slate-800 p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h2 className="text-sm font-bold text-white">
                    Paso 2 · Reglas del Firewall por Acción (Default-Deny)
                  </h2>
                  <p className="text-xs text-slate-400">
                    Todo lo que no tenga una regla explícita abajo se niega automáticamente y queda registrado.
                  </p>
                </div>
              </div>

              <form
                onSubmit={handleAddRule}
                className="grid grid-cols-1 sm:grid-cols-6 gap-2.5 p-3.5 rounded-xl bg-slate-950 border border-slate-800"
              >
                <select
                  value={newRuleAgent}
                  onChange={(e) => setNewRuleAgent(e.target.value)}
                  className="px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700 text-xs text-white"
                >
                  <option value="*">Todas las personas / agentes (*)</option>
                  {data.agents.map((a) => {
                    const owner = getHumanOwner(a.id, a.name);
                    return (
                      <option key={a.id} value={a.id}>
                        {owner.personName} ({a.name})
                      </option>
                    );
                  })}
                </select>

                <select
                  value={newRuleConnector}
                  onChange={(e) => setNewRuleConnector(e.target.value)}
                  className="px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700 text-xs text-white"
                >
                  {data.connectors.map((c) => (
                    <option key={c.id} value={c.id}>
                      {c.id}
                    </option>
                  ))}
                </select>

                <input
                  type="text"
                  value={newRulePattern}
                  onChange={(e) => setNewRulePattern(e.target.value)}
                  placeholder="Patrón tool (ej. cmf_*)"
                  className="px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700 text-xs text-white font-mono"
                  required
                />

                <select
                  value={newRuleDecision}
                  onChange={(e) => setNewRuleDecision(e.target.value as DecisionType)}
                  className="px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700 text-xs text-white"
                >
                  <option value="ALLOW">ALLOW (Permitir)</option>
                  <option value="REQUIRE_APPROVAL">REQUIRE_APPROVAL (Humano)</option>
                  <option value="DENY">DENY (Bloquear)</option>
                </select>

                <div className="flex items-center gap-1.5">
                  <input
                    type="number"
                    min={0}
                    value={newRuleCost}
                    onChange={(e) => setNewRuleCost(Number(e.target.value))}
                    className="w-16 px-2 py-1.5 rounded bg-slate-900 border border-slate-700 text-xs text-white"
                    title="Costo en créditos"
                  />
                  <input
                    type="number"
                    min={0}
                    value={newRuleTtl}
                    onChange={(e) => setNewRuleTtl(Number(e.target.value))}
                    className="w-20 px-2 py-1.5 rounded bg-slate-900 border border-slate-700 text-xs text-white"
                    title="Caché TTL (segundos)"
                  />
                </div>

                <button
                  type="submit"
                  disabled={busyAction === "add_rule"}
                  className="px-3 py-1.5 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-bold text-xs flex items-center justify-center gap-1 cursor-pointer"
                >
                  <Plus className="w-3.5 h-3.5" /> Agregar Regla
                </button>
              </form>

              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="text-slate-400 border-b border-slate-800">
                    <tr>
                      <th className="py-2 pr-3">Persona / Agente</th>
                      <th className="py-2 pr-3">Conector</th>
                      <th className="py-2 pr-3">Herramienta</th>
                      <th className="py-2 pr-3">Decisión</th>
                      <th className="py-2 pr-3">Costo / Caché</th>
                      <th className="py-2 pr-3">Restricciones</th>
                      <th className="py-2 text-right">Acción</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/60">
                    {data.policies.map((pol) => {
                      const polAgent = data.agents.find((a) => a.id === pol.agentId);
                      const polOwner =
                        pol.agentId === "*"
                          ? null
                          : getHumanOwner(pol.agentId, polAgent?.name);
                      return (
                      <tr key={pol.id} className="hover:bg-slate-800/30">
                        <td className="py-2.5 pr-3">
                          {pol.agentId === "*" ? (
                            <div>
                              <div className="font-semibold text-slate-200">Todos (*)</div>
                              <div className="text-[11px] text-slate-500">Regla transversal</div>
                            </div>
                          ) : (
                            <div>
                              <div className="font-semibold text-white">
                                {polOwner?.personName}
                              </div>
                              <div className="text-[11px] text-slate-400 flex items-center gap-1">
                                <Bot className="w-3 h-3 text-slate-500 shrink-0" />
                                <span>{polAgent?.name ?? pol.agentId}</span>
                              </div>
                            </div>
                          )}
                        </td>
                        <td className="py-2.5 pr-3 font-mono text-slate-400">{pol.connectorId}</td>
                        <td className="py-2.5 pr-3 font-mono text-white">{pol.toolPattern}</td>
                        <td className="py-2.5 pr-3">
                          <span
                            className={`text-[10px] font-bold px-2 py-0.5 rounded border ${
                              pol.decision === "ALLOW"
                                ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/30"
                                : pol.decision === "REQUIRE_APPROVAL"
                                  ? "bg-amber-500/15 text-amber-300 border-amber-500/30"
                                  : "bg-rose-500/15 text-rose-300 border-rose-500/30"
                            }`}
                          >
                            {pol.decision}
                          </span>
                        </td>
                        <td className="py-2.5 pr-3 text-slate-300">
                          {pol.costCredits} créd. ·{" "}
                          {pol.cacheTtlSec > 0 ? `${Math.round(pol.cacheTtlSec / 60)}m caché` : "sin caché"}
                        </td>
                        <td className="py-2.5 pr-3 font-mono text-[11px] text-slate-400">
                          {pol.argConstraints ? JSON.stringify(pol.argConstraints) : "—"}
                        </td>
                        <td className="py-2.5 text-right">
                          <button
                            onClick={() => handleDeleteRule(pol.id)}
                            className="p-1 text-slate-500 hover:text-rose-400 cursor-pointer"
                            title="Eliminar regla"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </td>
                      </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        )}

        {/* TAB 4: CONNECTORS, POLICY PACKS & MCP AUTODISCOVERY */}
        {activeTab === "connectors" && (
          <div className="space-y-6">
            {/* Active Vault Connectors */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {data.connectors.map((c) => (
                <div
                  key={c.id}
                  className="rounded-xl bg-slate-900/80 border border-slate-800 p-4 space-y-2.5"
                >
                  <div className="flex items-center justify-between">
                    <div>
                      <span className="text-[10px] font-mono uppercase px-2 py-0.5 rounded bg-cyan-500/15 text-cyan-300">
                        {c.kind.toUpperCase()}
                      </span>
                      <h3 className="text-sm font-bold text-white mt-1">{c.name}</h3>
                    </div>
                    <span className="text-xs px-2.5 py-1 rounded-full bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 flex items-center gap-1">
                      <Lock className="w-3 h-3" /> Vault Activo
                    </span>
                  </div>
                  <p className="text-xs font-mono text-slate-400 truncate">{c.endpointUrl}</p>
                  <div className="flex flex-wrap gap-2 text-[11px] text-slate-300">
                    <span className="px-2 py-0.5 rounded bg-slate-800">
                      Credencial: <strong>{c.authEnvVar}</strong> (oculta al agente)
                    </span>
                    <span className="px-2 py-0.5 rounded bg-slate-800">
                      {c.discoveredTools.length} tools expuestas
                    </span>
                    {c.dlpEnabled && (
                      <span className="px-2 py-0.5 rounded bg-indigo-500/20 text-indigo-300">
                        DLP Activo
                      </span>
                    )}
                    {c.antiInjectionEnabled && (
                      <span className="px-2 py-0.5 rounded bg-amber-500/20 text-amber-300">
                        Anti-Injection Activo
                      </span>
                    )}
                  </div>
                </div>
              ))}
            </div>

            {/* Policy Packs (1-Click Templates) */}
            <div className="rounded-xl bg-slate-900/80 border border-slate-800 p-5 space-y-3">
              <div>
                <h2 className="text-sm font-bold text-white">
                  Plantillas Listas (Policy Packs por Industria)
                </h2>
                <p className="text-xs text-slate-400">
                  El equipo de Seguridad aplica packs pre-validados por industria sin escribir reglas desde cero.
                </p>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3.5">
                {data.policyPacks.map((pack) => (
                  <div
                    key={pack.id}
                    className="p-4 rounded-xl bg-slate-950 border border-slate-800 flex flex-col justify-between gap-3"
                  >
                    <div className="space-y-1.5">
                      <span className="text-[10px] font-bold uppercase text-emerald-400">
                        {pack.sector}
                      </span>
                      <h3 className="text-xs font-bold text-white">{pack.name}</h3>
                      <p className="text-xs text-slate-400">{pack.description}</p>
                    </div>
                    <button
                      onClick={() => handleInstallPack(pack.id)}
                      disabled={busyAction === `pack_${pack.id}`}
                      className="w-full px-3 py-2 rounded-lg bg-slate-800 hover:bg-emerald-500 hover:text-slate-950 text-slate-200 font-semibold text-xs transition cursor-pointer"
                    >
                      {busyAction === `pack_${pack.id}`
                        ? "Instalando Pack…"
                        : `Aplicar Pack (${pack.rules.length} reglas)`}
                    </button>
                  </div>
                ))}
              </div>
            </div>

            {/* MCP Autodiscovery Wizard */}
            <div className="rounded-xl bg-slate-900/80 border border-slate-800 p-5 space-y-4">
              <div>
                <h2 className="text-sm font-bold text-white">
                  Autodescubrimiento Universal MCP (Conectar cualquier herramienta de la empresa)
                </h2>
                <p className="text-xs text-slate-400">
                  Pega cualquier servidor MCP remoto: la Aduana interroga <code className="text-cyan-300">tools/list</code>, guarda la llave en el Vault y te deja elegir qué herramientas permitir o exigir aprobación humana.
                </p>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-4 gap-2.5">
                <input
                  type="text"
                  value={discName}
                  onChange={(e) => setDiscName(e.target.value)}
                  placeholder="Nombre del conector"
                  className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-white"
                />
                <input
                  type="text"
                  value={discId}
                  onChange={(e) => setDiscId(e.target.value)}
                  placeholder="ID (ej. erp_mcp)"
                  className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-white font-mono"
                />
                <input
                  type="url"
                  value={discUrl}
                  onChange={(e) => setDiscUrl(e.target.value)}
                  placeholder="https://api.croma.run/mcp"
                  className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-white font-mono"
                />
                <div className="flex gap-2">
                  <input
                    type="password"
                    value={discToken}
                    onChange={(e) => setDiscToken(e.target.value)}
                    placeholder="API Key (vacío = Vault Croma)"
                    className="flex-1 px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-white"
                  />
                  <button
                    onClick={handleDiscoverMcp}
                    disabled={busyAction === "discover"}
                    className="px-3.5 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs flex items-center gap-1.5 shrink-0 cursor-pointer"
                  >
                    <Search className="w-3.5 h-3.5" />
                    {busyAction === "discover" ? "Buscando…" : "Descubrir"}
                  </button>
                </div>
              </div>

              {discovered && (
                <div className="p-4 rounded-xl bg-slate-950 border border-cyan-500/30 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="text-xs text-cyan-300 font-semibold">
                      Servidor detectado: <strong>{discovered.serverName}</strong> ·{" "}
                      {discovered.totalTools} herramientas encontradas
                    </div>
                    <div className="flex items-center gap-2">
                      <input
                        type="text"
                        value={discFilter}
                        onChange={(e) => setDiscFilter(e.target.value)}
                        placeholder="Filtrar (ej. cmf, sii, pjud)…"
                        className="px-2.5 py-1 rounded bg-slate-900 border border-slate-700 text-xs text-white"
                      />
                      <button
                        onClick={handleSaveDiscoveredConnector}
                        disabled={busyAction === "save_connector"}
                        className="px-3 py-1.5 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-bold text-xs cursor-pointer"
                      >
                        Guardar Conector y Reglas
                      </button>
                    </div>
                  </div>

                  <div className="max-h-64 overflow-y-auto divide-y divide-slate-800">
                    {discovered.tools
                      .filter(
                        (t) =>
                          !discFilter ||
                          t.name.toLowerCase().includes(discFilter.toLowerCase()) ||
                          t.description.toLowerCase().includes(discFilter.toLowerCase())
                      )
                      .slice(0, 40)
                      .map((t) => {
                        const mode = toolSelections[t.name] || "DENY";
                        return (
                          <div
                            key={t.name}
                            className="py-2 flex items-center justify-between gap-3 text-xs"
                          >
                            <div className="min-w-0">
                              <div className="font-mono font-semibold text-white">{t.name}</div>
                              <div className="text-slate-400 truncate">{t.description}</div>
                            </div>
                            <select
                              value={mode}
                              onChange={(e) =>
                                setToolSelections((s) => ({
                                  ...s,
                                  [t.name]: e.target.value as DecisionType,
                                }))
                              }
                              className="px-2 py-1 rounded bg-slate-900 border border-slate-700 text-xs text-white shrink-0"
                            >
                              <option value="DENY">DENY (Ocultar/Bloquear)</option>
                              <option value="ALLOW">ALLOW (Permitir)</option>
                              <option value="REQUIRE_APPROVAL">REQUIRE_APPROVAL (Humano)</option>
                            </select>
                          </div>
                        );
                      })}
                  </div>
                </div>
              )}
            </div>
          </div>
        )}
      </main>
    </div>
  );
}
