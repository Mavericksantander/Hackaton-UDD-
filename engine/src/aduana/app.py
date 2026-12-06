"""App FastAPI: /mcp (gateway MCP), /v1/execute (REST/hooks) y /v1/admin/* (API del panel)."""
from __future__ import annotations

import asyncio
import contextlib
import hmac
import json
import secrets

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse

from .config import Settings
from .core import Aduana
from .gateway_mcp import McpAuth, build_mcp
from .schemas import DecideRequest, ExecuteRequest


MAX_BODY_BYTES = 64 * 1024  # muy por encima de lo que acepta el motor (8 KB de argumentos) y de un mensaje MCP normal


class BodyLimit:
    """ASGI: rechaza cuerpos grandes antes de leerlos. El guard de tamaño del motor actúa cuando el JSON ya está
    en memoria; este límite evita llegar hasta ahí."""

    def __init__(self, app, max_bytes: int = MAX_BODY_BYTES):
        self.app, self.max_bytes = app, max_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            headers = {k.lower(): v for k, v in scope["headers"]}
            length = headers.get(b"content-length")
            if length is None and b"transfer-encoding" in headers:
                return await self._reject(send, 411, "Se requiere Content-Length: no se aceptan cuerpos por trozos.")
            if length is not None and (not length.isdigit() or int(length) > self.max_bytes):
                return await self._reject(send, 413, f"El cuerpo supera el máximo de {self.max_bytes} bytes.")
        await self.app(scope, receive, send)

    @staticmethod
    async def _reject(send, status: int, detail: str) -> None:
        body = json.dumps({"detail": detail}, ensure_ascii=False).encode()
        await send({"type": "http.response.start", "status": status,
                    "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]})
        await send({"type": "http.response.body", "body": body})


def create_app(settings: Settings | None = None) -> FastAPI:
    aduana = Aduana(settings)
    _, manager = build_mcp(aduana)
    # I12: el panel siempre exige token. Si no se configuro, se genera uno y solo se muestra en esta consola,
    # asi un agente con shell no puede aprobar sus propias acciones.
    admin_token = aduana.s.admin_token or secrets.token_urlsafe(24)
    if not aduana.s.admin_token:
        print(f"[aduana] ADUANA_ADMIN_TOKEN generado para esta sesion: {admin_token}", flush=True)

    @contextlib.asynccontextmanager
    async def lifespan(_: FastAPI):
        async with manager.run():
            yield

    app = FastAPI(title="Aduana para Agentes", version="0.1.0", lifespan=lifespan)
    app.add_middleware(CORSMiddleware, allow_origins=["http://localhost:5173", "http://localhost:3000"],
                       allow_methods=["*"], allow_headers=["*"])
    app.add_middleware(BodyLimit)
    app.state.aduana = aduana
    app.state.admin_token = admin_token
    app.mount("/mcp", McpAuth(aduana, manager))  # cliente: http://localhost:8000/mcp/

    def agent_from_header(authorization: str | None = Header(default=None)):
        token = authorization[7:] if authorization and authorization.lower().startswith("bearer ") else None
        agent = aduana.registry.authenticate(token)
        if agent is None:
            raise HTTPException(401, "Token de aduana invalido o ausente")
        return agent

    def admin(x_admin_token: str | None = Header(default=None)):
        if not x_admin_token or not hmac.compare_digest(x_admin_token.encode(), admin_token.encode()):
            raise HTTPException(401, "Admin token requerido")

    @app.get("/health")
    def health():
        return {"ok": True, "offline": aduana.s.offline}

    @app.post("/v1/execute")
    async def execute(req: ExecuteRequest, agent=Depends(agent_from_header)):
        return (await aduana.execute(agent, req.tool, req.args, req.wait)).as_dict()

    # --- API del panel ---
    @app.get("/v1/admin/overview", dependencies=[Depends(admin)])
    def overview():
        return aduana.overview()

    @app.get("/v1/admin/events", dependencies=[Depends(admin)])
    def events(since: int = 0, limit: int = 200):
        return aduana.store.events(since, limit)

    @app.get("/v1/admin/stream", dependencies=[Depends(admin)])
    async def stream(since: int = 0):
        async def gen():
            last = since
            while True:
                for e in aduana.store.events(last, 100):
                    last = max(last, e.get("seq", last))
                    yield f"data: {json.dumps(e, ensure_ascii=False)}\n\n"
                await asyncio.sleep(0.5)
        return StreamingResponse(gen(), media_type="text/event-stream")

    @app.get("/v1/admin/approvals", dependencies=[Depends(admin)])
    def approvals(estado: str | None = None):
        return aduana.store.approvals(estado)

    @app.post("/v1/admin/approvals/{aid}/decide", dependencies=[Depends(admin)])
    async def decide(aid: str, body: DecideRequest):
        try:
            return (await aduana.decide(aid, body.decision, body.approver)).as_dict()
        except KeyError:
            raise HTTPException(404, "Aprobacion no encontrada")

    @app.post("/v1/admin/agents/{agent_id}/revoke", dependencies=[Depends(admin)])
    def revoke(agent_id: str):
        if agent_id not in aduana.registry.agents:
            raise HTTPException(404, "Agente no encontrado")
        return {"agent": agent_id, "revoked": True, "invalidated_approvals": aduana.revoke(agent_id)}

    @app.post("/v1/admin/agents/{agent_id}/restore", dependencies=[Depends(admin)])
    def restore(agent_id: str):
        if agent_id not in aduana.registry.agents:
            raise HTTPException(404, "Agente no encontrado")
        aduana.store.restore(agent_id)
        return {"agent": agent_id, "revoked": False}

    @app.get("/v1/admin/integrity", dependencies=[Depends(admin)])
    def integrity():
        return aduana.integrity()

    @app.get("/v1/admin/evidence", dependencies=[Depends(admin)])
    def evidence():
        return {"integrity": aduana.integrity(), "overview": aduana.overview(),
                "audit_entries": list(aduana.journal.entries())}

    return app


def main() -> None:
    import uvicorn
    uvicorn.run(create_app(), host="127.0.0.1", port=8000)


if __name__ == "__main__":
    main()
