# Contexto del proyecto — Aduana para agentes
**Documento para el agente de código. Objetivo: que analices esto y produzcas un plan de ejecución.**

---

## 0. Qué quiero de ti (agente de código)
Lee este documento completo y entrega:
1. Un **plan de ejecución** por hitos, con tareas concretas y dependencias.
2. Una **estructura de repositorio** propuesta (carpetas y módulos).
3. El **esquema del evento de traza** definido primero, porque es el contrato entre el gateway, Canopy y el panel.
4. Una lista de **supuestos y preguntas** que necesites resueltas antes de codear.
No empieces a construir hasta tener el plan. Marca lo que esté sin confirmar en vez de inventarlo.

---

## 1. Misión
Construir la **aduana MCP**: una capa única entre cualquier agente de IA y las herramientas reales de una empresa, que identifica al agente, permite / pide aprobación / bloquea cada acción según reglas fijas, controla el gasto con caché y presupuesto, y registra todo en una caja negra verificable. Principio rector: **el agente nunca tiene las credenciales de terceros; la aduana sí.**

## 2. Contexto y restricciones
- Es para un hackatón (Hack Infra Futuro). Entrega el **domingo 13:00**. Quedan ~20 horas de desarrollo efectivo.
- Equipo de 4: 1 comercial, 3 en informática/web (manejan Python y React).
- Track: Infraestructura y Dev Tools.
- Cliente foco: empresas reguladas (fintech, bancos, seguros).
- La demo se evalúa con rúbrica: Impacto 35%, Creatividad 25%, Funcionalidad 25%, Complejidad técnica 15%. Funcionalidad premia un flujo que funcione de punta a punta, no muchas cosas a medias.

## 3. Stack definido
- Backend: Python 3.11+, `uv`, FastAPI.
- Motor de autorización y caja negra: `canopy-runtime` (ver sección 5). No reimplementar.
- Protocolo: SDK oficial `mcp` de Python (FastMCP sobre Streamable HTTP / SSE).
- Base de datos: SQLite (con SQLAlchemy) para la demo; migrable a PostgreSQL.
- Panel: React + Vite + Tailwind CSS. En vivo por polling o SSE.
- Validación: Pydantic.

## 4. Arquitectura: monolito modular
Un solo servicio FastAPI con módulos separados. El núcleo de decisión se usa como librería (Canopy) para que corra igual en el gateway remoto y en el hook local de Claude Code.

Módulos:
- `gateway_mcp` — servidor MCP de la aduana (`/mcp`). **Net-new nuestro.**
- `execute_rest` — endpoint REST `/v1/execute` para agentes propios y el hook de Claude Code.
- `policy` — carga y evalúa reglas vía Canopy.
- `vault` — bóveda de credenciales; guarda las llaves de terceros (Croma, Firecrawl) y las usa al reenviar. El agente solo tiene un token de la aduana.
- `connectors` — adaptadores a herramientas reales. MVP: proxy MCP hacia Croma.
- `cache_budget` — caché por hash con TTL y conteo de créditos gastados/ahorrados.
- `injection_filter` — sanitiza y extrae a esquema el contenido web no confiable (Firecrawl).
- `audit` — envoltura sobre la caja negra de Canopy + verificación de integridad.
- `approvals` — cola de aprobación humana; pausa la ejecución hasta que el panel resuelva.
- `panel_api` — API que el frontend React consume (eventos, métricas, aprobaciones).

### Flujo de una llamada por el gateway MCP
1. El agente llama una tool por `/mcp` con su token `Bearer aduana_...`.
2. `vault`/`gateway` identifica al agente y valida el token.
3. `policy` llama a `authorize_action()` de Canopy → ALLOW / DENY / REQUIRE_APPROVAL.
4. Si DENY → se registra y se devuelve el bloqueo.
5. Si REQUIRE_APPROVAL → `approvals` pausa y espera la decisión del panel.
6. Si ALLOW → `cache_budget` revisa caché; si hay acierto, responde sin pagar; si no, `connectors` llama a la herramienta real con la llave del `vault`.
7. Si la respuesta viene de web pública, pasa por `injection_filter` antes de volver al agente.
8. `audit` registra la decisión (cadena de hashes de Canopy) y `cache_budget` suma el costo.
9. El `panel_api` expone el evento; el panel lo muestra en vivo.

## 5. Canopy — qué reusar (referencia de integración)
Librería Python, `pip install canopy-runtime`. Licencia Apache 2.0. **No menciona MCP**: la capa MCP la construimos nosotros encima.

- **Decisión:** `authorize_action(agent_ctx, action_type, action_payload)` → dict con `decision` (ALLOW / DENY / REQUIRE_APPROVAL), `authorization_id`, `trace_id`, `policy_snapshot`. **Devuelve de inmediato**; el que llama debe hacer cumplir la aprobación (nosotros pausamos en `approvals`).
  - `agent_ctx` incluye `public_key` (único por agente; idealmente una clave ECDSA real), `created_at`, `trace_id`, `environment`.
- **Reglas:** YAML con clave `rules:`, condiciones `when_all`, `deny_regex`, `require_approval`. Validar con `canopy-lint-policy`. Activar con `CANOPY_POLICY_FILE=<ruta>`.
- **Caja negra:** `audit.log` append-only a prueba de manipulación, encadenado por `authorization_id`. Verificar con `canopy-verify audit.log` o `HashChainAuditLog("audit.log").verify_integrity()`.
- **Enganche:** decorador `@safe_tool` y adaptadores para LangChain, LangGraph, CrewAI, AutoGen, OpenAI Agents SDK.
- **Gateway HTTP opcional:** `pip install canopy-runtime[gateway]`, `uvicorn canopy.service:app`. Endpoints: `/v1/authorize`, `/v1/agents/register`, `/v1/audit`, `/v1/dashboard`, `/v1/approvals/decide`. Requiere `CANOPY_API_KEYS`. Evaluar si nos apoyamos en este gateway o solo en la librería; para la capa MCP probablemente conviene la librería directa.
- **CLI:** `canopy-console` (operador), `canopy-incident` (timeline por trace), `canopy-verify`, `canopy-report`.
- **Límite honesto:** es autorización, no sandboxing; combinar con contención.

## 6. Qué construimos nosotros
Capa MCP, bóveda de credenciales + proxy real, caché y presupuesto, filtro anti-injection, cola de aprobación con pausa real, panel de la demo, y autenticación de personas al panel (magic link en demo; SSO + roles + step-up como hoja de ruta).

## 7. Proveedores (datos investigados, SIN probar — confirmar con mentores)
- **Croma** (`https://api.croma.run`, MCP en `/mcp`): datos oficiales de Chile (CMF, Ley Chile, Poder Judicial, Contraloría, SII). Todas las llamadas POST con `Authorization: Bearer`. Créditos: 1 por dataset, 10 por consulta en vivo, aciertos de caché gratis. Errores: 402 `plan_limit_reached`, 429 con header `Retry-After`. La forma de la respuesta es inconsistente en la doc (a veces envuelta en `data`, a veces `as_of` + `results[]`): imprimir una respuesta real antes de parsear.
- **Firecrawl**: scraping web → Markdown/JSON. Clave `fc-...`. 1 crédito por página, 5 con extracción JSON. El evento da ~5.000 créditos. Usar para la página trampa del ataque y para debida diligencia.
- **ElevenLabs**: voz (TTS) y transcripción (Scribe). No es fuente de datos. Opcional en el MVP.

## 8. Modelo de datos (mínimo)
- `agentes`: id, nombre, token_hash, public_key, estado (activo/revocado), creado.
- `politicas`: gestionadas por Canopy en YAML (no tabla propia en el MVP).
- `eventos`: id, hora, agente, herramienta, args, decisión, motivo, costo_creditos, cache_hit, authorization_id, trace_id. (La integridad encadenada la aporta el `audit.log` de Canopy; la tabla `eventos` es la vista para el panel.)
- `cache`: clave = `SHA256(conector + tool + args_normalizados)`, valor, ttl, creado.
- `aprobaciones`: evento, estado (pendiente/aprobado/rechazado), aprobador, hora.
- `presupuesto`: agente, creditos_gastados, creditos_ahorrados, tope.

## 9. Contrato del evento de traza (defínelo primero)
Campos mínimos que comparten gateway, auditoría y panel:
`hora, agente, herramienta, args, decision (allow|ask|block), motivo, costo, cache_hit, authorization_id, trace_id`.
Este es el contrato que desbloquea el trabajo en paralelo: el panel puede empezar con eventos falsos con esta forma y luego cambiar a `fetch` del backend sin tocar la UI.

## 10. Las tres jugadas de la demo (deben funcionar de punta a punta)
1. **Normal (verde):** consulta a Croma → ALLOW. Repetir → acierto de caché, 0 créditos.
2. **Ataque (rojo):** página trampa con instrucción oculta vía Firecrawl → bloqueo con motivo.
3. **Aprobación (amarillo):** acción sensible (pago) → REQUIRE_APPROVAL, pausa real, aprobación desde el panel.
Respaldo: script Python que genere los eventos sin IA en vivo + video grabado.

## 11. Hitos sugeridos (ajústalos en tu plan)
- **H0:** repo, contrato del evento, `authorize_action()` corriendo con una política YAML mínima.
- **H1:** primer flujo completo — agente → gateway MCP → Canopy → Croma → evento en el panel.
- **H2:** caché + presupuesto con ahorro medible; bloqueo de injection con Firecrawl; cola de aprobación.
- **H3:** panel pulido con los tres colores; números reales; script de respaldo y video.
- **H4:** congelar, ensayar la demo.

## 12. Fuera de alcance (MVP)
Conectores OpenAPI y SQL, DLP/redacción de PII, policy packs, autodescubrimiento desde el dashboard, export PDF firmado, SSO + step-up, helper LLM para resumir aprobaciones. Se mencionan en el pitch como hoja de ruta.

## 13. Preguntas abiertas a resolver antes/durante
- ¿Las reglas del evento permiten reusar Canopy (librería pública del equipo)? Declararlo al jurado.
- ¿Qué endpoints de Croma están habilitados para el evento?
- ¿Nos apoyamos en el gateway HTTP de Canopy o solo en la librería para la capa MCP?
- ¿El plan de ChatGPT permite conector MCP remoto, o se demuestra con un script?
- ¿Cómo exige la demo la pausa real en REQUIRE_APPROVAL (long-polling vs. ticket asíncrono)?
