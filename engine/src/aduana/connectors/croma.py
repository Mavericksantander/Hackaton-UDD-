"""Proxy MCP hacia Croma (datos oficiales de Chile). La llave vive en la boveda, nunca en el agente.

SIN PROBAR contra la API real: la forma de la respuesta es inconsistente segun la doc de Croma.
Se devuelve el texto tal cual; imprimir una respuesta real antes de parsear.
"""
from __future__ import annotations

import json
import os
from typing import Any

import httpx

from .base import ToolSpec

_Q = {"type": "object", "properties": {"query": {"type": "string"}, "year": {"type": "number"}}, "required": ["query"]}

TOOLS = [
    ToolSpec("croma.cmf_sanctions_search", "Busca resoluciones de sancion de la CMF (Chile).", _Q, cost=10, ttl=86400),
    ToolSpec("croma.leychile_norms_search", "Busca leyes y normas vigentes en Ley Chile.", _Q, cost=10, ttl=86400),
    ToolSpec("croma.pjud_supreme_court_rulings_search", "Busca sentencias de la Corte Suprema.", _Q, cost=10, ttl=86400),
]

_MOCK = {
    "croma.cmf_sanctions_search": {"as_of": "2026-12-05", "results": [
        {"sanction_id": "CMF-2024-0123", "entity": "Entidad Demo S.A.", "summary": "Multa por incumplimiento de deber de informacion."}]},
    "croma.leychile_norms_search": {"as_of": "2026-12-05", "results": [
        {"norm_id": "1187323", "title": "Ley 21.521 - Ley Fintec", "status": "vigente"}]},
    "croma.pjud_supreme_court_rulings_search": {"as_of": "2026-12-05", "results": [
        {"rol": "12345-2024", "caratula": "Demo con Demo", "year": 2024}]},
}


class CromaConnector:
    name = "croma"
    tools = TOOLS

    def __init__(self, offline: bool):
        self.offline = offline
        self.url = os.getenv("CROMA_MCP_URL", "https://api.croma.run/mcp")

    async def call(self, tool: str, args: dict[str, Any], secret: str | None) -> str:
        if self.offline or not secret:
            return json.dumps(_MOCK[f"croma.{tool}"], ensure_ascii=False)
        payload = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": args}}
        headers = {"Authorization": f"Bearer {secret}", "Accept": "application/json, text/event-stream"}
        async with httpx.AsyncClient(timeout=30) as client:
            r = await client.post(self.url, json=payload, headers=headers)
        if r.status_code == 402:
            raise RuntimeError("Croma: plan_limit_reached (402)")
        if r.status_code == 429:
            raise RuntimeError(f"Croma: rate limit (429), Retry-After={r.headers.get('Retry-After')}")
        r.raise_for_status()
        return r.text
