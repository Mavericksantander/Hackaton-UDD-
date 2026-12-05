"""Pipeline de la aduana: identidad -> default-deny -> limites por argumento -> Canopy -> aprobacion -> cache/presupuesto -> conector -> filtro -> auditoria."""
from __future__ import annotations

import asyncio
import hashlib
import json
import threading
import uuid
from dataclasses import dataclass
from typing import Any

from canopy import authorize_action
from canopy.audit import HashChainAuditLog

from . import injection_filter
from .approvals import ApprovalWaiters
from .config import Settings
from .connectors import build_catalog
from .registry import Agent, Registry
from .schemas import TraceEvent, now_iso
from .store import Store
from .vault import Vault

CREATED_AT = "2026-12-05T00:00:00Z"  # fijo: identidad (AVID) estable entre sesiones


@dataclass
class Outcome:
    status: str  # ok | blocked | pending_approval | rejected | error
    decision: str  # allow | ask | block
    motivo: str
    content: str = ""
    costo: int = 0
    cache_hit: bool = False
    aprobacion_id: str | None = None
    trace_id: str = ""
    authorization_id: str = ""

    def as_dict(self) -> dict[str, Any]:
        return self.__dict__.copy()


def cache_key(tool_id: str, args: dict[str, Any]) -> str:
    return hashlib.sha256(f"{tool_id}::{json.dumps(args, sort_keys=True, ensure_ascii=False)}".encode()).hexdigest()


class Aduana:
    def __init__(self, settings: Settings | None = None):
        self.s = settings or Settings()
        self.store = Store(self.s.db_path)
        self.registry = Registry(self.s.policy_dir / "agents.yaml")
        self.vault = Vault()
        self.catalog, self.connectors = build_catalog(self.s.offline)
        self.audit = HashChainAuditLog(self.s.audit_log)
        self.waiters = ApprovalWaiters()
        self._canopy_lock = threading.Lock()
        for a in self.registry.agents.values():
            self.store.ensure_budget(a.id, a.budget)

    # ---------- Canopy ----------
    def _canopy(self, agent: Agent, action: str, payload: dict[str, Any], trace_id: str) -> dict[str, Any]:
        ctx = {"public_key": agent.public_key, "created_at": CREATED_AT, "trace_id": trace_id,
               "environment": "demo", "agent_id": agent.id}
        with self._canopy_lock:
            return authorize_action(ctx, action, payload,
                                    policy_file=self.s.policy_dir / "canopy.yaml", audit_log_path=self.s.audit_log)

    def _record(self, agent: Agent, tool: str, args: dict, decision: str, motivo: str, capa: str, trace_id: str,
                auth_id: str = "", costo: int = 0, cache_hit: bool = False, approval_id: str | None = None) -> None:
        self.store.add_event(TraceEvent(id=uuid.uuid4().hex[:12], agente=agent.id, herramienta=tool, args=args,
                                        decision=decision, motivo=motivo, costo=costo, cache_hit=cache_hit,
                                        authorization_id=auth_id, trace_id=trace_id, capa=capa, aprobacion_id=approval_id))

    def _block(self, agent: Agent, tool: str, args: dict, synthetic: str, motivo: str, capa: str, trace_id: str,
               extra: dict | None = None) -> Outcome:
        """Bloqueo decidido por la aduana: queda igualmente en la cadena de Canopy."""
        r = self._canopy(agent, synthetic, {"tool": tool, "motivo": motivo, **(extra or {})}, trace_id)
        auth = r.get("authorization_id", "")
        self._record(agent, tool, args, "block", motivo, capa, trace_id, auth)
        return Outcome("blocked", "block", motivo, trace_id=trace_id, authorization_id=auth)

    # ---------- pipeline ----------
    async def execute(self, agent: Agent, tool_id: str, args: dict[str, Any], wait: bool = True) -> Outcome:
        trace_id = uuid.uuid4().hex
        spec = self.catalog.get(tool_id)

        if self.store.is_revoked(agent.id):
            return self._block(agent, tool_id, args, "aduana.agent_revoked", "Agente revocado: acceso cortado.", "revocado", trace_id)

        if spec is None or tool_id not in agent.allow:
            return self._block(agent, tool_id, args, "aduana.default_deny",
                               f"Default-deny: '{agent.id}' no tiene regla para '{tool_id}'.", "default_deny", trace_id)

        cons = agent.allow[tool_id]
        mx = cons.get("max")
        if mx:
            try:
                val = float(args.get(mx["field"], 0))
            except (TypeError, ValueError):
                val = float("inf")
            if val > mx["value"]:
                return self._block(agent, tool_id, args, "aduana.arg_bound",
                                   f"Argumento fuera de limite: {mx['field']}={args.get(mx['field'])} supera el maximo {mx['value']}.",
                                   "arg_bound", trace_id)

        r = self._canopy(agent, tool_id, args, trace_id)
        decision, reason, auth_id = r["decision"], r.get("reason", ""), r.get("authorization_id", "")

        if decision == "DENY":
            self._record(agent, tool_id, args, "block", reason, "canopy", trace_id, auth_id)
            return Outcome("blocked", "block", reason, trace_id=trace_id, authorization_id=auth_id)

        if decision == "REQUIRE_APPROVAL":
            return await self._request_approval(agent, tool_id, args, reason, trace_id, auth_id, wait)

        return await self._run(agent, tool_id, args, trace_id, auth_id)

    async def _run(self, agent: Agent, tool_id: str, args: dict, trace_id: str, auth_id: str,
                   approval_id: str | None = None) -> Outcome:
        spec = self.catalog[tool_id]
        key = cache_key(tool_id, args)
        if spec.ttl:
            hit = self.store.cache_get(key)
            if hit is not None:
                self.store.add_saved(agent.id, spec.cost)
                self._record(agent, tool_id, args, "allow", f"CACHE_HIT: 0 creditos, +{spec.cost} ahorrados.", "cache",
                             trace_id, auth_id, 0, True, approval_id)
                return Outcome("ok", "allow", "Respuesta desde cache.", hit, 0, True, approval_id, trace_id, auth_id)

        budget = self.store.budget(agent.id)
        if spec.cost > budget["restantes"]:
            return self._block(agent, tool_id, args, "aduana.budget_exceeded",
                               f"BUDGET_EXCEEDED: quedan {budget['restantes']} creditos y la llamada cuesta {spec.cost}.",
                               "budget", trace_id)

        connector = self.connectors[spec.connector]
        try:
            raw = await connector.call(tool_id.split(".", 1)[1], args, self.vault.get(spec.connector))
        except Exception as exc:  # noqa: BLE001 - se informa al agente sin filtrar secretos
            msg = self.vault.scrub(f"Error del conector: {exc}")
            self._record(agent, tool_id, args, "block", msg, "conector", trace_id, auth_id)
            return Outcome("error", "block", msg, trace_id=trace_id, authorization_id=auth_id)

        raw = self.vault.scrub(raw)
        if spec.untrusted:
            findings = injection_filter.scan(raw)
            if findings:
                motivo = "Prompt injection detectado en contenido web: " + "; ".join(findings)
                self.store.add_spent(agent.id, spec.cost)  # el scraping ya se pago
                return self._block(agent, tool_id, args, "aduana.injection_blocked", motivo, "injection_filter",
                                   trace_id, {"url": args.get("url")})
            raw = injection_filter.sanitize(raw)

        if spec.ttl:
            self.store.cache_set(key, raw, spec.ttl)
        self.store.add_spent(agent.id, spec.cost)
        self._record(agent, tool_id, args, "allow", "Permitido.", "canopy", trace_id, auth_id, spec.cost, False, approval_id)
        return Outcome("ok", "allow", "Permitido.", raw, spec.cost, False, approval_id, trace_id, auth_id)

    # ---------- aprobaciones ----------
    async def _request_approval(self, agent: Agent, tool_id: str, args: dict, reason: str, trace_id: str,
                                auth_id: str, wait: bool) -> Outcome:
        aid = "apr_" + uuid.uuid4().hex[:10]
        self.store.add_approval({"id": aid, "agente": agent.id, "herramienta": tool_id, "args": args,
                                 "trace_id": trace_id, "authorization_id": auth_id, "creada": now_iso()})
        self.waiters.register(aid)
        self._record(agent, tool_id, args, "ask", f"Requiere aprobacion humana ({aid}): {reason}", "approval",
                     trace_id, auth_id, 0, False, aid)
        if not wait:
            return Outcome("pending_approval", "ask", f"Pendiente de aprobacion humana: {aid}. Consulta aduana_check_approval.",
                           aprobacion_id=aid, trace_id=trace_id, authorization_id=auth_id)
        resolved = await self.waiters.wait(aid, self.s.approval_timeout_s)
        return self._outcome_from_approval(aid, resolved)

    def _outcome_from_approval(self, aid: str, resolved: bool = True) -> Outcome:
        ap = self.store.approval(aid)
        assert ap is not None
        base = dict(aprobacion_id=aid, trace_id=ap["trace_id"], authorization_id=ap["authorization_id"])
        if ap["estado"] == "pendiente":
            msg = "Tiempo de espera agotado: sigue pendiente." if resolved is False else "Pendiente."
            return Outcome("pending_approval", "ask", f"{msg} ({aid})", **base)
        if ap["estado"] == "rechazado":
            return Outcome("rejected", "block", f"Rechazado por {ap['aprobador']}.", **base)
        res = ap["resultado"] or {}
        return Outcome(res.get("status", "ok"), res.get("decision", "allow"), res.get("motivo", "Aprobado."),
                       res.get("content", ""), res.get("costo", 0), False, aid, ap["trace_id"], ap["authorization_id"])

    async def decide(self, aid: str, decision: str, approver: str) -> Outcome:
        ap = self.store.approval(aid)
        if ap is None:
            raise KeyError(aid)
        if ap["estado"] != "pendiente":
            return self._outcome_from_approval(aid)
        agent = self.registry.agents[ap["agente"]]
        if decision == "reject":
            self.store.resolve_approval(aid, "rechazado", approver, now_iso(), None)
            self._record(agent, ap["herramienta"], ap["args"], "block", f"Rechazado por {approver}.", "approval",
                         ap["trace_id"], ap["authorization_id"], 0, False, aid)
        else:
            out = await self._run(agent, ap["herramienta"], ap["args"], ap["trace_id"], ap["authorization_id"], aid)
            self.store.resolve_approval(aid, "aprobado", approver, now_iso(),
                                        {"status": out.status, "decision": out.decision, "motivo": f"Aprobado por {approver}.",
                                         "content": out.content, "costo": out.costo})
        self.waiters.release(aid)
        return self._outcome_from_approval(aid)

    def events_last(self) -> dict[str, Any]:
        return self.store.events(limit=100000)[-1]

    # ---------- panel ----------
    def integrity(self) -> dict[str, Any]:
        ok = self.audit.verify_integrity()
        return {"valid": bool(ok), "entries": sum(1 for _ in self.audit.iter_entries()), "checked_at": now_iso()}

    def overview(self) -> dict[str, Any]:
        agents = []
        for a in self.registry.agents.values():
            agents.append({"id": a.id, "name": a.name, "revoked": self.store.is_revoked(a.id), **self.store.budget(a.id)})
        evs = self.store.events(limit=100000)
        return {"agents": agents, "integrity": self.integrity(),
                "totals": {"eventos": len(evs), "allow": sum(e["decision"] == "allow" for e in evs),
                           "ask": sum(e["decision"] == "ask" for e in evs), "block": sum(e["decision"] == "block" for e in evs),
                           "creditos_gastados": sum(a["gastados"] for a in agents), "creditos_ahorrados": sum(a["ahorrados"] for a in agents)}}
