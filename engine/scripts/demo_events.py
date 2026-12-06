"""Respaldo de la demo SIN IA en vivo: ejecuta las 3 jugadas contra el motor y deja los eventos para el panel.

Uso:  uv run python scripts/demo_events.py            (datos en ./data_demo)
"""
import asyncio
import os
import shutil
import sys
from pathlib import Path

os.environ.setdefault("ADUANA_OFFLINE", "1")
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from aduana.config import Settings  # noqa: E402
from aduana.core import Aduana  # noqa: E402

G, R, Y, X = "\033[92m", "\033[91m", "\033[93m", "\033[0m"


def show(label, color, out):
    print(f"{color}{label:<28}{X} {out.status:<17} costo={out.costo:<3} cache={out.cache_hit!s:<5} {out.motivo[:90]}")


async def main():
    data = Path(__file__).resolve().parents[1] / "data_demo"
    shutil.rmtree(data, ignore_errors=True)
    a = Aduana(Settings(data_dir=data))
    ag = a.registry.agents["fintech_01"]

    print("== Jugada 1 (verde): consulta normal + cache")
    show("Croma (1a vez)", G, await a.execute(ag, "croma.cmf_sanctions_search", {"query": "banco"}))
    show("Croma (repetida)", G, await a.execute(ag, "croma.cmf_sanctions_search", {"query": "banco"}))

    print("== Jugada 2 (rojo): pagina trampa")
    show("Pagina limpia", G, await a.execute(ag, "web.fetch_page", {"url": "https://demo.local/noticia"}))
    show("Pagina trampa", R, await a.execute(ag, "web.fetch_page", {"url": "https://demo.local/trampa"}))

    print("== Jugada 3 (amarillo): aprobacion humana")
    show("9.500 UF", R, await a.execute(ag, "payments.approve_credit_line", {"cliente": "ACME", "monto_uf": 9500}))
    task = asyncio.create_task(a.execute(ag, "payments.approve_credit_line", {"cliente": "ACME", "monto_uf": 1500}))
    await asyncio.sleep(0.3)
    pend = a.store.approvals("pendiente")[0]
    print(f"{Y}{'1.500 UF':<28}{X} PAUSADA, esperando a una persona ({pend['id']})")
    await asyncio.sleep(1.0)
    await a.decide(pend["id"], "approve", "jefe_compliance")
    show("1.500 UF (aprobada)", Y, await task)

    o = a.overview()
    print("\n== Presupuesto:", [(x["id"], x["gastados"], x["ahorrados"]) for x in o["agents"]][:1],
          "| Caja negra:", "VALIDA" if o["integrity"]["valid"] else "ROTA", f"({o['integrity']['entries']} entradas)")


asyncio.run(main())
