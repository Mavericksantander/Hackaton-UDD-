"""Motor de decisión: guards (I4-I7) -> reglas (I1-I3) -> entrada 'authorize' en la cadena."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

from .canonical import canonical, normalize, sha256_hex
from .journal import Journal
from .policy import Policy

MAX_ARGS_BYTES = 8192
_JSON_TYPES = {"string": (str,), "number": (int, float), "integer": (int,), "boolean": (bool,),
               "object": (dict,), "array": (list,)}


@dataclass(frozen=True)
class Decision:
    decision: Literal["ALLOW", "REQUIRE_APPROVAL", "DENY"]
    rule_id: str
    reason: str
    action_digest: str
    authorization_id: str = ""


def validate_schema(schema: dict[str, Any], args: dict[str, Any]) -> str | None:
    """I6: subconjunto de JSON Schema suficiente para las tools. additionalProperties es False por defecto."""
    props: dict[str, Any] = schema.get("properties") or {}
    for req in schema.get("required") or []:
        if req not in args:
            return f"falta el campo requerido '{req}'"
    if not schema.get("additionalProperties", False):
        extra = sorted(set(args) - set(props))
        if extra:
            return f"campos no permitidos: {', '.join(extra)}"
    for name, value in args.items():
        expected = (props.get(name) or {}).get("type")
        if not expected:
            continue
        types = _JSON_TYPES.get(expected, ())
        bad_bool = isinstance(value, bool) and expected in ("number", "integer")
        if bad_bool or not isinstance(value, types):
            return f"'{name}' debe ser {expected}"
    return None


class Engine:
    def __init__(self, policy: Policy, journal: Journal, schemas: dict[str, dict[str, Any]]):
        self.policy, self.journal, self.schemas = policy, journal, schemas

    def action_digest(self, agent_id: str, tool: str, args: dict[str, Any]) -> str:
        """Identifica la acción exacta: la aprobación queda atada a esto (I8)."""
        return sha256_hex(canonical({"agent": agent_id, "tool": tool, "args": normalize(args),
                                     "policy": self.policy.digest}))

    def _decide(self, agent_id: str, tool: str, args: dict[str, Any]) -> tuple[str, str, str]:
        # I7: solo se evalúan acciones declaradas
        if tool not in self.policy.actions:
            return "DENY", "guard:unclassified", f"La acción '{tool}' no está declarada en la policy."
        # I4: sin truncar; lo demasiado grande se niega
        size = len(canonical(args).encode("utf-8"))
        if size > MAX_ARGS_BYTES:
            return "DENY", "guard:oversize", f"Argumentos de {size} bytes superan el máximo de {MAX_ARGS_BYTES}."
        # I6: schema estricto
        problem = validate_schema(self.schemas.get(tool) or {"type": "object", "properties": {}}, args)
        if problem:
            return "DENY", "guard:schema", f"Argumentos inválidos para '{tool}': {problem}."

        allow = approval = deny = None
        for rule in self.policy.rules_for(tool):
            ok, unknown = rule.matches(agent_id, args)
            if not ok:
                continue
            note = f" (desconocido: {', '.join(unknown)})" if unknown else ""
            hit = (rule.id, f"Regla {rule.id}: {rule.describe()}{note}.")
            if rule.effect == "deny" and deny is None:
                deny = hit
            elif rule.effect == "require_approval" and approval is None:
                approval = hit
            elif rule.effect == "allow" and allow is None:
                allow = hit
        # I2: gana lo más restrictivo. I1: sin allow, se niega (una aprobación no habilita a quien no tiene permiso).
        if deny:
            return "DENY", *deny
        if allow is None:
            return "DENY", "default_deny", f"Default-deny: '{agent_id}' no tiene regla que permita '{tool}'."
        if approval:
            return "REQUIRE_APPROVAL", *approval
        return "ALLOW", *allow

    def evaluate(self, agent_id: str, tool: str, args: dict[str, Any], trace_id: str = "") -> Decision:
        args = normalize(args)  # I5: todo se evalúa sobre el valor normalizado
        decision, rule_id, reason = self._decide(agent_id, tool, args)
        digest = self.action_digest(agent_id, tool, args)
        auth = self.journal.append("authorize", agent=agent_id, tool=tool, action_digest=digest, decision=decision,
                                   rule_id=rule_id, reason=reason, policy_digest=self.policy.digest,
                                   trace_id=trace_id or None)
        return Decision(decision, rule_id, reason, digest, auth)
