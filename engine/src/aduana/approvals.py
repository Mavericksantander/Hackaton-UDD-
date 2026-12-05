"""Cola de aprobacion humana con pausa real: la llamada espera hasta que el panel resuelva."""
from __future__ import annotations

import asyncio


class ApprovalWaiters:
    def __init__(self) -> None:
        self._events: dict[str, asyncio.Event] = {}

    def register(self, approval_id: str) -> None:
        self._events[approval_id] = asyncio.Event()

    def release(self, approval_id: str) -> None:
        ev = self._events.get(approval_id)
        if ev:
            ev.set()

    async def wait(self, approval_id: str, timeout: float) -> bool:
        ev = self._events.get(approval_id)
        if ev is None:
            return False
        try:
            await asyncio.wait_for(ev.wait(), timeout)
            return True
        except asyncio.TimeoutError:
            return False
        finally:
            self._events.pop(approval_id, None)
