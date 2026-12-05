# Motor de la Aduana (Python)

Gateway **MCP** + firewall por acción + bóveda + caché/presupuesto + caja negra verificable, sobre
[`canopy-runtime`](https://pypi.org/project/canopy-runtime/) (Apache 2.0). Diseño: `../docs/STACK-2.md`.

> El agente nunca tiene las llaves. La aduana sí. Es autorización, no sandboxing: controlamos lo que pasa por la aduana.

## Probarlo (2 minutos, sin llaves ni red)

```bash
cd engine
uv sync
uv run pytest                      # 10 pruebas: las 3 jugadas + seguridad
uv run python scripts/demo_events.py   # respaldo de la demo sin IA
ADUANA_OFFLINE=1 uv run aduana     # servidor en http://127.0.0.1:8000
```

Sin `CROMA_API_KEY` el motor usa conectores **simulados**. Con llaves reales (`.env.example`) llama a Croma/Firecrawl,
**pero esa ruta aún no está probada contra las APIs reales**: imprime una respuesta real antes de parsear.

## Conectar un agente por MCP

URL `http://127.0.0.1:8000/mcp` (Streamable HTTP, con o sin `/` final). Con Claude Code:

```bash
claude mcp add --transport http aduana http://127.0.0.1:8000/mcp --header "Authorization: Bearer aduana_fintech_01"
```

| Agente | Token (demo) | Tope | Puede |
|---|---|---|---|
| `fintech_01` | `aduana_fintech_01` | 120 | Croma CMF/LeyChile, web, línea de crédito ≤ 5.000 UF (con aprobación) |
| `legal_02` | `aduana_legal_02` | 80 | Ley Chile, Corte Suprema |
| `externo_15` | `aduana_externo_15` | 15 | Solo CMF (se agota con 1 consulta de 10 → prueba el tope) |

Cada agente **solo ve** las tools que su política le permite. Más: `aduana_whoami`, `aduana_check_approval`.
Prueba por script: `uv run python scripts/mcp_smoke.py http://127.0.0.1:8000/mcp aduana_fintech_01`.

## Pipeline (`src/aduana/core.py`)
token → revocado? → **default-deny** → límite por argumento → **Canopy** (`policies/canopy.yaml`) →
aprobación humana (pausa real) → **caché**/presupuesto → conector (llave de la bóveda) → **filtro anti-injection** → caja negra.

## Qué hay dónde
| Módulo | Rol |
|---|---|
| `gateway_mcp.py` | Servidor MCP `/mcp`, auth por token |
| `app.py` | FastAPI: `/v1/execute`, `/v1/admin/*` (panel, SSE en `/v1/admin/stream`) |
| `core.py` | Pipeline y aprobaciones |
| `registry.py`, `policies/agents.yaml` | Agentes, tokens (hash), permisos |
| `vault.py`, `connectors/` | Llaves de terceros y proxies (Croma, web, pagos simulados) |
| `injection_filter.py` | Heurísticas anti-injection (regex; no es infalible) |
| `store.py` | SQLite: eventos, caché, presupuesto, aprobaciones |
| `schemas.py` | **Contrato del evento** que consume el panel |

## Para iterar
- Reglas nuevas: `policies/canopy.yaml` (valida con `uv run canopy-lint-policy policies/canopy.yaml`) y `policies/agents.yaml`.
- Verificar la caja negra: `uv run canopy-verify data/audit.log`.
- Pendientes conocidos: confirmar con mentores el uso de Canopy y los endpoints de Croma; panel React; claves ECDSA por agente;
  `/v1/admin/*` es público salvo que definas `ADUANA_ADMIN_TOKEN`; el filtro anti-injection es por patrones.
