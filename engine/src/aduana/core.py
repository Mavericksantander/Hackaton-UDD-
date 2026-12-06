"""Pipeline de la aduana: identidad -> motor v2 (guards + policy) -> aprobacion -> cache/presupuesto -> conector -> filtro -> evidencia."""
from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass
from typing import Any

from . import injection_filter
from .approvals import ApprovalWaiters
from .config import Settings
from .connectors import build_catalog
from .motor import Engine, Journal, Policy
from .motor.canonical import KeyCollision, NormalizedArgs, normalize_args, omitted, sha256_hex
from .registry import Agent, Registry
from .schemas import TraceEvent, now_iso
from .store import Store
from .vault import Vault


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


MAX_TOOL_NAME = 128


def tool_label(tool_id: str) -> str:
    """El nombre de la tool llega del agente y se escribe en la cadena en cada intento: se acota aquí.
    Un nombre largo o no imprimible nunca es una tool declarada, así que basta con un rótulo y su hash."""
    if len(tool_id) <= MAX_TOOL_NAME and tool_id.isprintable():
        return tool_id
    digest = hashlib.sha256(tool_id.encode("utf-8", "surrogatepass")).hexdigest()[:16]
    head = tool_id[:32].encode("ascii", "backslashreplace").decode()
    return f"{head}...[{len(tool_id)} caracteres, sha256 {digest}]"


def _capa(rule_id: str) -> str:
    if rule_id == "default_deny":
        return "default_deny"
    return "guard" if rule_id.startswith("guard:") else "policy"


class Aduana:
    def __init__(self, settings: Settings | None = None):
        self.s = settings or Settings()
        self.store = Store(self.s.db_path)
        self.registry = Registry(self.s.policy_dir / "agents.yaml")
        self.vault = Vault()
        self.catalog, self.connectors = build_catalog(self.s.offline)
        self.policy = Policy.load(self.s.policy_dir / "policy.yaml")
        missing = sorted(self.policy.actions - set(self.catalog))
        if missing:
            raise RuntimeError(f"La policy declara tools que ningún conector ofrece: {missing}")
        unknown = sorted(self.policy.agent_ids - set(self.registry.agents))
        if unknown:
            raise RuntimeError(f"La policy nombra agentes que no existen en agents.yaml: {unknown}. "
                               "Una regla para un id mal escrito no le da permiso a nadie.")
        self.journal = Journal(self.s.audit_log, self.s.signing_key)
        self.engine = Engine(self.policy, self.journal, {t: s.schema for t, s in self.catalog.items()})
        self.waiters = ApprovalWaiters()
        for a in self.registry.agents.values():
            self.store.ensure_budget(a.id, a.budget)

    def allowed_tools(self, agent: Agent) -> list[str]:
        return self.policy.tools_for(agent.id)

    def _record(self, agent: Agent, tool: str, args: dict, decision: str, motivo: str, capa: str, trace_id: str,
                auth_id: str = "", costo: int = 0, cache_hit: bool = False, approval_id: str | None = None) -> None:
        self.store.add_event(TraceEvent(id=uuid.uuid4().hex[:12], agente=agent.id, herramienta=tool, args=args,
                                        decision=decision, motivo=motivo, costo=costo, cache_hit=cache_hit,
                                        authorization_id=auth_id, trace_id=trace_id, capa=capa, aprobacion_id=approval_id))

    def _block(self, agent: Agent, tool: str, args: dict, motivo: str, capa: str, trace_id: str,
               approval_id: str | None = None) -> Outcome:
        """Bloqueo fuera del motor (revocado, presupuesto, injection en la respuesta): igual queda en la cadena."""
        auth = self.journal.append("blocked", agent=agent.id, tool=tool, layer=capa, reason=motivo,
                                   approval_id=approval_id, trace_id=trace_id)
        self._record(agent, tool, args, "block", motivo, capa, trace_id, auth, approval_id=approval_id)
        return Outcome("blocked", "block", motivo, aprobacion_id=approval_id, trace_id=trace_id, authorization_id=auth)

    # ---------- revocación ----------
    def _gate(self, agent: Agent, tool_id: str, args: NormalizedArgs, trace_id: str,
              approval_id: str | None = None) -> Outcome | None:
        """Un agente revocado no avanza. Se consulta al entrar y de nuevo justo antes de ejecutar, porque entre
        ambos puede pasar una espera de aprobación."""
        if not self.store.is_revoked(agent.id):
            return None
        return self._block(agent, tool_id, args, "Agente revocado: acceso cortado.", "revocado", trace_id, approval_id)

    def revoke(self, agent_id: str) -> list[str]:
        """Revoca al agente e invalida sus aprobaciones pendientes. Devuelve los ids invalidados."""
        agent = self.registry.agents[agent_id]
        invalidated = self.store.revoke(agent_id)
        for aid in invalidated:
            ap = self.store.approval(aid)
            assert ap is not None
            self._block(agent, ap["herramienta"], omitted("aprobacion invalidada por revocacion"),
                        "Aprobacion invalidada: el agente fue revocado.", "revocado", ap["trace_id"], aid)
            self.waiters.release(aid)
        return invalidated

    # ---------- pipeline ----------
    async def execute(self, agent: Agent, tool_id: str, args: dict[str, Any], wait: bool = True) -> Outcome:
        trace_id = uuid.uuid4().hex
        tool_id = tool_label(tool_id)
        revoked = self._gate(agent, tool_id, omitted("no evaluado: agente revocado"), trace_id)
        if revoked:
            return revoked

        d = self.engine.evaluate(agent.id, tool_id, args, trace_id)
        if d.decision == "DENY":
            self._record(agent, tool_id, d.args, "block", d.reason, _capa(d.rule_id), trace_id, d.authorization_id)
            return Outcome("blocked", "block", d.reason, trace_id=trace_id, authorization_id=d.authorization_id)
        if d.decision == "REQUIRE_APPROVAL":
            return await self._request_approval(agent, tool_id, d.args, d.reason, trace_id, d.authorization_id,
                                                d.action_digest, wait)
        return await self._run(agent, tool_id, d.args, trace_id, d.authorization_id, d.action_digest)

    async def _run(self, agent: Agent, tool_id: str, args: NormalizedArgs, trace_id: str, auth_id: str, digest: str,
                   approval_id: str | None = None) -> Outcome:
        if not isinstance(args, NormalizedArgs):
            raise TypeError("_run solo ejecuta los argumentos que el motor evaluó (Decision.args o "
                            "normalize_args(...)). Pasar el dict recibido permite evaluar un valor y ejecutar otro.")
        revoked = self._gate(agent, tool_id, args, trace_id, approval_id)
        if revoked:
            return revoked
        spec = self.catalog[tool_id]
        key = cache_key(tool_id, args)
        if spec.ttl:
            hit = self.store.cache_get(key)
            if hit is not None:
                self.store.add_saved(agent.id, spec.cost)
                self.journal.append("executed", agent=agent.id, tool=tool_id, action_digest=digest, cost=0,
                                    cache_hit=True, result_hash=sha256_hex(hit), approval_id=approval_id,
                                    trace_id=trace_id)
                self._record(agent, tool_id, args, "allow", f"CACHE_HIT: 0 creditos, +{spec.cost} ahorrados.", "cache",
                             trace_id, auth_id, 0, True, approval_id)
                return Outcome("ok", "allow", "Respuesta desde cache.", hit, 0, True, approval_id, trace_id, auth_id)

        if not self.store.reserve(agent.id, spec.cost):  # I10: reserva atómica antes de llamar
            restantes = self.store.budget(agent.id)["restantes"]
            return self._block(agent, tool_id, args,
                               f"BUDGET_EXCEEDED: quedan {restantes} creditos y la llamada cuesta {spec.cost}.",
                               "budget", trace_id, approval_id)

        connector = self.connectors[spec.connector]
        try:
            raw = await connector.call(tool_id.split(".", 1)[1], args, self.vault.get(spec.connector))
        except Exception as exc:  # noqa: BLE001 - se informa al agente sin filtrar secretos
            self.store.refund(agent.id, spec.cost)
            msg = self.vault.scrub(f"Error del conector: {exc}")
            return self._block(agent, tool_id, args, msg, "conector", trace_id, approval_id)

        raw = self.vault.scrub(raw)
        if spec.untrusted:
            findings = injection_filter.scan(raw)
            if findings:  # el scraping ya se pagó: no se devuelve la reserva
                motivo = "Prompt injection detectado en contenido web: " + "; ".join(findings)
                return self._block(agent, tool_id, args, motivo, "injection_filter", trace_id, approval_id)
            raw = injection_filter.sanitize(raw)

        if spec.ttl:
            self.store.cache_set(key, raw, spec.ttl)
        self.journal.append("executed", agent=agent.id, tool=tool_id, action_digest=digest, cost=spec.cost,
                            cache_hit=False, result_hash=sha256_hex(raw), approval_id=approval_id, trace_id=trace_id)
        self._record(agent, tool_id, args, "allow", "Permitido.", "policy", trace_id, auth_id, spec.cost, False, approval_id)
        return Outcome("ok", "allow", "Permitido.", raw, spec.cost, False, approval_id, trace_id, auth_id)

    # ---------- aprobaciones ----------
    async def _request_approval(self, agent: Agent, tool_id: str, args: NormalizedArgs, reason: str, trace_id: str,
                                auth_id: str, digest: str, wait: bool) -> Outcome:
        aid = "apr_" + uuid.uuid4().hex[:10]
        self.store.add_approval({"id": aid, "agente": agent.id, "herramienta": tool_id, "args": args,
                                 "trace_id": trace_id, "authorization_id": auth_id, "creada": now_iso(),
                                 "action_digest": digest})
        self.journal.append("approval_requested", agent=agent.id, tool=tool_id, action_digest=digest,
                            approval_id=aid, trace_id=trace_id)
        self._record(agent, tool_id, args, "ask", f"Requiere aprobacion humana ({aid}): {reason}", "approval",
                     trace_id, auth_id, 0, False, aid)
        if not wait:
            return Outcome("pending_approval", "ask", f"Pendiente de aprobacion humana: {aid}. Consulta aduana_check_approval.",
                           aprobacion_id=aid, trace_id=trace_id, authorization_id=auth_id)
        self.waiters.register(aid)  # solo quien se queda esperando necesita que lo despierten
        resolved = await self.waiters.wait(aid, self.s.approval_timeout_s)
        return self._outcome_from_approval(aid, resolved)

    def _outcome_from_approval(self, aid: str, resolved: bool = True) -> Outcome:
        ap = self.store.approval(aid)
        assert ap is not None
        base = dict(aprobacion_id=aid, trace_id=ap["trace_id"], authorization_id=ap["authorization_id"])
        if ap["estado"] == "pendiente":
            msg = "Tiempo de espera agotado: sigue pendiente." if resolved is False else "Pendiente."
            return Outcome("pending_approval", "ask", f"{msg} ({aid})", **base)
        if ap["estado"] == "ejecutando":
            return Outcome("pending_approval", "ask", f"Aprobada, en ejecucion ({aid}).", **base)
        if ap["estado"] == "invalidada":
            motivo = (ap["resultado"] or {}).get("motivo", "La solicitud cambio despues de pedirse: no se ejecuta.")
            return Outcome("rejected", "block", motivo, **base)
        if ap["estado"] == "rechazado":
            return Outcome("rejected", "block", f"Rechazado por {ap['aprobador']}.", **base)
        res = ap["resultado"] or {}
        return Outcome(res.get("status", "ok"), res.get("decision", "allow"), res.get("motivo", "Aprobado."),
                       res.get("content", ""), res.get("costo", 0), False, aid, ap["trace_id"], ap["authorization_id"])

    async def decide(self, aid: str, decision: str, approver: str) -> Outcome:
        ap = self.store.approval(aid)
        if ap is None:
            raise KeyError(aid)
        if not self.store.claim_approval(aid):  # I9: otra decisión ya la tomó
            return self._outcome_from_approval(aid)
        agent = self.registry.agents[ap["agente"]]
        tool, trace = ap["herramienta"], ap["trace_id"]
        try:
            args = normalize_args(ap["args"])  # se guardaron normalizados: si ya no lo están, alguien los editó
        except KeyCollision as exc:
            args = omitted(f"llaves que quedan iguales al normalizar: {exc}")

        # I8: la acción que se aprueba debe ser exactamente la que se pidió. Se compara contra la cadena firmada,
        # no contra la fila de la base de datos, que es justo lo que alguien podría haber editado.
        requested = self.journal.requested_digest(aid)
        if self.engine.action_digest(agent.id, tool, args) != requested:  # None si nunca se pidió
            self.store.resolve_approval(aid, "invalidada", approver, now_iso(), None)
            self._block(agent, tool, args, "Aprobacion invalidada: la solicitud no coincide con la pedida.",
                        "approval", trace, aid)
        elif decision == "reject":
            self.journal.append("approval_decided", agent=agent.id, tool=tool, action_digest=requested,
                                approval_id=aid, approver=approver, decision="DENY", trace_id=trace)
            self.store.resolve_approval(aid, "rechazado", approver, now_iso(), None)
            self._record(agent, tool, args, "block", f"Rechazado por {approver}.", "approval",
                         trace, ap["authorization_id"], 0, False, aid)
        else:
            self.journal.append("approval_decided", agent=agent.id, tool=tool, action_digest=requested,
                                approval_id=aid, approver=approver, decision="ALLOW", trace_id=trace)
            out = await self._run(agent, tool, args, trace, ap["authorization_id"], requested, aid)
            self.store.resolve_approval(aid, "aprobado", approver, now_iso(),
                                        {"status": out.status, "decision": out.decision,
                                         "motivo": f"Aprobado por {approver}." if out.status == "ok" else out.motivo,
                                         "content": out.content, "costo": out.costo})
        self.waiters.release(aid)
        return self._outcome_from_approval(aid)

    def events_last(self) -> dict[str, Any]:
        return self.store.events(limit=100000)[-1]

    # ---------- panel ----------
    def integrity(self) -> dict[str, Any]:
        ok, broken_at = self.journal.verify()
        return {"valid": ok, "broken_at": broken_at, "entries": sum(1 for _ in self.journal.entries()),
                "policy_digest": self.policy.digest, "public_key": self.journal.public_key, "checked_at": now_iso()}

    def overview(self) -> dict[str, Any]:
        agents = []
        for a in self.registry.agents.values():
            agents.append({"id": a.id, "name": a.name, "revoked": self.store.is_revoked(a.id), **self.store.budget(a.id)})
        evs = self.store.events(limit=100000)
        return {"agents": agents, "integrity": self.integrity(),
                "totals": {"eventos": len(evs), "allow": sum(e["decision"] == "allow" for e in evs),
                           "ask": sum(e["decision"] == "ask" for e in evs), "block": sum(e["decision"] == "block" for e in evs),
                           "creditos_gastados": sum(a["gastados"] for a in agents), "creditos_ahorrados": sum(a["ahorrados"] for a in agents)}}
