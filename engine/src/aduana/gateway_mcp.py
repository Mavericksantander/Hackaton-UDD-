"""Servidor MCP de la aduana (Streamable HTTP en /mcp).

El agente se autentica con `Authorization: Bearer aduana_...` y ve solo las tools que su
politica le permite. Nunca recibe llaves de terceros: las usa la boveda al reenviar.
"""
from __future__ import annotations

import contextvars
import json
from typing import Any

import mcp.types as types
from mcp.server.lowlevel import Server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager

from .core import Aduana
from .registry import Agent

current_agent: contextvars.ContextVar[Agent | None] = contextvars.ContextVar("current_agent", default=None)

INSTRUCTIONS = (
    "Estas conectado a la Aduana para Agentes: firewall por accion, presupuesto/cache y caja negra verificable. "
    "Usa aduana_whoami para ver tu presupuesto y tus permisos. Si una accion devuelve PENDING_HUMAN_APPROVAL, "
    "un humano debe aprobarla en el panel; consulta aduana_check_approval."
)

WHOAMI = types.Tool(name="aduana_whoami", description="Tu identidad, presupuesto de creditos, ahorro por cache y herramientas permitidas.",
                    inputSchema={"type": "object", "properties": {}})
CHECK = types.Tool(name="aduana_check_approval", description="Estado de una accion que espera aprobacion humana.",
                   inputSchema={"type": "object", "properties": {"approval_id": {"type": "string"}}, "required": ["approval_id"]})


def build_mcp(aduana: Aduana) -> tuple[Server, StreamableHTTPSessionManager]:
    server: Server = Server("aduana-para-agentes", instructions=INSTRUCTIONS)

    @server.list_tools()
    async def list_tools() -> list[types.Tool]:
        agent = current_agent.get()
        if agent is None:
            return []
        tools = [WHOAMI, CHECK]
        for tool_id in aduana.allowed_tools(agent):  # solo lo permitido por la policy: el resto ni siquiera se ve
            spec = aduana.catalog.get(tool_id)
            if spec:
                tools.append(types.Tool(name=spec.mcp_name, description=f"[Aduana] {spec.description} (costo: {spec.cost} cred.)",
                                        inputSchema=spec.schema))
        return tools

    @server.call_tool(validate_input=False)
    async def call_tool(name: str, arguments: dict[str, Any] | None) -> list[types.TextContent]:
        agent = current_agent.get()
        if agent is None:
            raise PermissionError("Token de aduana invalido.")
        args = arguments or {}

        if name == "aduana_whoami":
            body = {"agent": agent.id, "name": agent.name, "revoked": aduana.store.is_revoked(agent.id),
                    "budget": aduana.store.budget(agent.id), "firewall": "default-deny",
                    "allowed_tools": [t.replace(".", "__") for t in aduana.allowed_tools(agent)]}
            return [types.TextContent(type="text", text=json.dumps(body, ensure_ascii=False, indent=2))]

        if name == "aduana_check_approval":
            ap = aduana.store.approval(str(args.get("approval_id", "")))
            if not ap or ap["agente"] != agent.id:
                raise ValueError("Ticket no encontrado para este agente.")
            out = aduana._outcome_from_approval(ap["id"]) if ap["estado"] != "pendiente" else None
            body = {"approval_id": ap["id"], "estado": ap["estado"], "aprobador": ap["aprobador"],
                    "resultado": out.content if out else None}
            return [types.TextContent(type="text", text=json.dumps(body, ensure_ascii=False))]

        tool_id = name.replace("__", ".", 1)
        out = await aduana.execute(agent, tool_id, args, wait=True)
        if out.status == "ok":
            tag = "CACHE_HIT (0 creditos)" if out.cache_hit else f"{out.costo} creditos"
            return [types.TextContent(type="text", text=f"[aduana · {tag} · trace {out.trace_id[:8]}]\n{out.content}")]
        if out.status == "pending_approval":
            return [types.TextContent(type="text", text=f"PENDING_HUMAN_APPROVAL {out.aprobacion_id}: {out.motivo}")]
        raise PermissionError(f"BLOQUEADO por la aduana: {out.motivo}")

    manager = StreamableHTTPSessionManager(app=server, stateless=True, json_response=True)
    return server, manager


class McpAuth:
    """ASGI: identifica al agente por su token antes de entregar la peticion al servidor MCP."""

    def __init__(self, aduana: Aduana, manager: StreamableHTTPSessionManager):
        self.aduana, self.manager = aduana, manager

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.manager.handle_request(scope, receive, send)
        headers = {k.decode().lower(): v.decode() for k, v in scope["headers"]}
        auth = headers.get("authorization", "")
        token = auth[7:] if auth.lower().startswith("bearer ") else None
        agent = self.aduana.registry.authenticate(token)
        if agent is None:
            body = b'{"error":"unauthorized","detail":"Token de aduana invalido o ausente"}'
            await send({"type": "http.response.start", "status": 401,
                        "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]})
            await send({"type": "http.response.body", "body": body})
            return
        tok = current_agent.set(agent)
        try:
            await self.manager.handle_request(scope, receive, send)
        finally:
            current_agent.reset(tok)
