"""Policy v2: reglas declarativas con condiciones tipadas y semántica que falla cerrado.

Semántica (de PRÆTORE, policy semantics v2):
- Cada condición da True, False o UNKNOWN (campo ausente o de tipo incompatible).
- Una regla calza si ninguna condición es False y, además:
    allow                      -> ninguna es UNKNOWN
    deny / require_approval    -> UNKNOWN cuenta como calce (falla cerrado)
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .canonical import canonical, sha256_hex

EFFECTS = ("allow", "require_approval", "deny")
OPS = ("eq", "one_of", "prefix", "gt", "gte", "lt", "lte", "matches", "exists")
MAX_REGEX_LEN = 512
UNKNOWN = None  # tercer valor de verdad


class PolicyError(ValueError):
    """La policy no es válida: el servidor no debe arrancar con ella."""


def _is_number(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


@dataclass(frozen=True)
class Condition:
    field: str
    op: str
    value: Any = None
    regex: re.Pattern[str] | None = None

    def eval(self, args: dict[str, Any]) -> bool | None:
        if self.op == "exists":
            return self.field in args
        if self.field not in args:
            return UNKNOWN
        v = args[self.field]
        if self.op == "eq":
            if _is_number(v) and _is_number(self.value):
                return v == self.value
            return v == self.value if type(v) is type(self.value) else UNKNOWN
        if self.op == "one_of":
            return v in self.value
        if self.op == "prefix":
            return v.startswith(self.value) if isinstance(v, str) else UNKNOWN
        if self.op in ("gt", "gte", "lt", "lte"):
            if not _is_number(v):
                return UNKNOWN
            return {"gt": v > self.value, "gte": v >= self.value, "lt": v < self.value, "lte": v <= self.value}[self.op]
        if self.op == "matches":
            return bool(self.regex.search(v)) if isinstance(v, str) and self.regex else UNKNOWN
        raise PolicyError(f"operador desconocido {self.op!r}")  # no debería pasar: se valida al cargar

    def describe(self) -> str:
        return f"{self.field} {self.op}" + ("" if self.op == "exists" else f" {self.value}")


@dataclass(frozen=True)
class Rule:
    id: str
    actions: frozenset[str]
    effect: str
    agents: frozenset[str] = frozenset()
    conditions: tuple[Condition, ...] = ()

    def matches(self, agent_id: str, args: dict[str, Any]) -> tuple[bool, list[str]]:
        """Devuelve (calza, condiciones desconocidas). `agents` solo restringe reglas allow."""
        if self.effect == "allow" and self.agents and agent_id not in self.agents:
            return False, []
        unknown: list[str] = []
        for c in self.conditions:
            r = c.eval(args)
            if r is False:
                return False, []
            if r is UNKNOWN:
                unknown.append(c.describe())
        if unknown and self.effect == "allow":
            return False, []
        return True, unknown

    def describe(self) -> str:
        return ", ".join(c.describe() for c in self.conditions) or "sin condiciones"


@dataclass
class Policy:
    policy_id: str
    version: int
    actions: frozenset[str]
    rules: tuple[Rule, ...]
    digest: str = field(default="")

    @classmethod
    def load(cls, path: str | Path) -> "Policy":
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        return cls.from_dict(raw)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "Policy":
        if not isinstance(raw, dict) or raw.get("format_version") != 1:
            raise PolicyError("format_version debe ser 1")
        actions = raw.get("actions")
        if not isinstance(actions, list) or not actions:
            raise PolicyError("'actions' debe declarar al menos una tool")
        declared = frozenset(str(a) for a in actions)
        for a in declared:
            if not a.isascii() or not a.isprintable() or a != a.strip() or " " in a:
                raise PolicyError(f"acción inválida {a!r}: solo ASCII imprimible, sin espacios")

        rules: list[Rule] = []
        seen: set[str] = set()
        for i, r in enumerate(raw.get("rules") or []):
            rid = str(r.get("id") or "").strip()
            if not rid or rid in seen:
                raise PolicyError(f"regla #{i}: id vacío o repetido ({rid!r})")
            seen.add(rid)
            effect = r.get("effect")
            if effect not in EFFECTS:
                raise PolicyError(f"regla {rid}: effect debe ser uno de {EFFECTS}")
            acts = r.get("action")
            acts = [acts] if isinstance(acts, str) else list(acts or [])
            if not acts:
                raise PolicyError(f"regla {rid}: falta 'action'")
            for a in acts:
                if a not in declared:
                    raise PolicyError(f"regla {rid}: la acción {a!r} no está declarada en 'actions'")
            conds = []
            for c in r.get("params") or []:
                op = c.get("op")
                if op not in OPS:
                    raise PolicyError(f"regla {rid}: operador {op!r} desconocido")
                if not c.get("field"):
                    raise PolicyError(f"regla {rid}: condición sin 'field'")
                value = c.get("value")
                rx = None
                if op == "matches":
                    if not isinstance(value, str) or len(value) > MAX_REGEX_LEN:
                        raise PolicyError(f"regla {rid}: regex ausente o de más de {MAX_REGEX_LEN} caracteres")
                    try:
                        rx = re.compile(value)
                    except re.error as exc:
                        raise PolicyError(f"regla {rid}: regex inválida: {exc}") from exc
                if op in ("gt", "gte", "lt", "lte") and not _is_number(value):
                    raise PolicyError(f"regla {rid}: {op} necesita un número")
                if op == "one_of" and not isinstance(value, list):
                    raise PolicyError(f"regla {rid}: one_of necesita una lista")
                if op == "prefix" and not isinstance(value, str):
                    raise PolicyError(f"regla {rid}: prefix necesita un string")
                conds.append(Condition(str(c["field"]), op, value, rx))
            rules.append(Rule(rid, frozenset(acts), effect, frozenset(r.get("agents") or []), tuple(conds)))

        p = cls(str(raw.get("policy_id", "")), int(raw.get("version", 1)), declared, tuple(rules))
        p.digest = sha256_hex(canonical(raw))
        return p

    def rules_for(self, action: str) -> list[Rule]:
        return [r for r in self.rules if action in r.actions]

    def tools_for(self, agent_id: str) -> list[str]:
        """Tools que el agente podría usar: las que tienen alguna regla allow que lo incluye."""
        out = []
        for a in sorted(self.actions):
            if any(r.effect == "allow" and (not r.agents or agent_id in r.agents) for r in self.rules_for(a)):
                out.append(a)
        return out
