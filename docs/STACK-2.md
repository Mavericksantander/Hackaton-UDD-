# Aduana para Agentes — Stack Tecnológico y Arquitectura Base

> **Propósito:** Capa única de firewall, bóveda de credenciales, control de presupuesto/caché y caja negra verificable (hash-chain) entre cualquier agente de IA y las herramientas reales de una empresa.
>
> **Cliente foco:** empresas reguladas (fintech, bancos, seguros). Usa el desarrollador; aprueba el jefe de tecnología, seguridad o cumplimiento.

---

## 1. Decisión de stack

Durante el diseño evaluamos dos caminos. **Se elige la Opción B**, porque el motor de autorización y la caja negra ya existen como librería Python probada (Canopy), y reescribirla en TypeScript sería reinventar en 20 horas algo resuelto.

### Opción B (SELECCIONADA): Backend Python con Canopy + Panel web
Reusamos la librería `canopy-runtime` como núcleo de decisión y auditoría, y construimos encima la **aduana MCP**: el gateway que pone la capa delante de las herramientas reales.
- **Backend / Aduana:** `Python 3.11+` + `uv` + `FastAPI` + `canopy-runtime` + SDK oficial `mcp` de Python.
- **Frontend / Panel:** `React + Vite` + `Tailwind CSS` consumiendo la API de FastAPI.
- **Base de datos:** `SQLite` para la demo (cero infraestructura), migración directa a `PostgreSQL`.

### Opción A (DESCARTADA): Monolito Full-Stack en TypeScript
Reescribir en TypeScript (Next.js + Bun) el pipeline `ALLOW | DENY | REQUIRE_APPROVAL` y el ledger encadenado con `SHA-256`.
- **Por qué se descarta:** reinventa un motor que ya existe y está testeado (Canopy), contradice la decisión de usar Python, y el equipo domina React pero no necesariamente Next.js/Bun en backend. Solo tendría sentido si las reglas del evento prohibieran apoyarse en una librería previa.

### Arquitectura: monolito modular
Un solo servicio FastAPI con módulos internos bien separados (gateway MCP, políticas, traza, presupuesto, API del panel). Se parte en servicios más adelante solo si hace falta. El núcleo de enforcement se usa como librería (Canopy) para que corra igual en el gateway remoto y en el hook local de Claude Code.

> **Candado antes de empezar (confirmar con mentores):** reusar Canopy, librería pública Apache 2.0 del equipo, debe estar permitido por las reglas del evento. Lo más probable es que sí (es open source), pero confírmenlo y sean transparentes con el jurado: "construimos la aduana MCP sobre Canopy, librería open source de nuestro equipo". La licencia Apache 2.0 permite uso comercial posterior.

---

## 2. Reparto: qué reusamos de Canopy vs qué construimos

### Reusamos de Canopy (NO reconstruir)
- **Motor de decisión:** `authorize_action(agent_ctx, action_type, action_payload)` devuelve `decision` (ALLOW / DENY / REQUIRE_APPROVAL) más `authorization_id`, `trace_id` y `policy_snapshot`.
- **Reglas en YAML:** clave `rules:` con condiciones `when_all`, `deny_regex` y `require_approval`. Se validan con `canopy-lint-policy` y se activan con `CANOPY_POLICY_FILE`.
- **Caja negra:** log append-only a prueba de manipulación (`audit.log`), encadenado por `authorization_id`. Se verifica con `canopy-verify` o `HashChainAuditLog("audit.log").verify_integrity()`.
- **Enganche al agente:** decorador `@safe_tool` y adaptadores para LangChain, LangGraph, CrewAI, AutoGen y OpenAI Agents SDK.
- **Backend HTTP opcional:** `pip install canopy-runtime[gateway]` levanta un servicio con `/v1/authorize`, `/v1/agents/register`, `/v1/audit`, `/v1/dashboard`, `/v1/approvals/decide`, protegido con `CANOPY_API_KEYS`.
- **Herramientas de operador:** consola interactiva (inspecciona el log, verifica la cadena, revisa aprobaciones), reconstrucción de incidentes por `trace`, y exportación a Excel.

### Construimos nosotros (nuestro valor + lo que cuenta como hecho en el evento)
- **Capa MCP (lo central y net-new):** Canopy no menciona MCP. El gateway MCP que pone la aduana delante de Croma y Firecrawl es trabajo nuestro, y es justo lo que pide el track.
- **Bóveda de credenciales + proxy real:** Canopy autoriza, pero no llama a la herramienta ni guarda llaves. El conector que llama a Croma con la `CROMA_API_KEY` que el agente nunca ve es nuestro.
- **Caché y presupuesto:** Canopy no tiene caché (lo más cercano a presupuesto es un umbral `spending_limit`). El caché por hash y el conteo de créditos ahorrados lo construimos nosotros.
- **Filtro anti-prompt-injection:** sanitización y extracción a esquema del contenido web de Firecrawl, antes de que llegue al modelo.
- **Panel de la demo:** el timeline en vivo, vistoso y legible a distancia (la consola de Canopy es de operador, no de demo).
- **Autenticación de personas al panel:** magic link para la demo; SSO (OIDC/SAML) + roles + step-up en acciones sensibles como modelo de producción.

> **Advertencia de enforcement:** `authorize_action()` devuelve de inmediato; quien llama debe hacer cumplir la aprobación. Cuando Canopy dice REQUIRE_APPROVAL, nuestro gateway tiene que **pausar de verdad** la llamada hasta que alguien apruebe en el panel. Y límite honesto: Canopy es autorización, no sandboxing; se combina con contención. El mensaje es "controlamos lo que pasa por la aduana", no "controlamos a la IA".

---

## 3. Herramientas y librerías por capa

### A. Puerta de entrada multi-IA
- **Servidor MCP remoto (`/mcp`):** SDK `mcp` de Python (`FastMCP` sobre Streamable HTTP / SSE). **Nuestro.**
- **Endpoint REST / hooks (`/v1/execute`):** para agentes propios o el hook pre-ejecución de Claude Code.
- **Validación de esquemas:** `Pydantic` antes de evaluar políticas.
- **Autenticación de agentes:** token propio por agente (`Authorization: Bearer aduana_...`), revocable en 1 clic. El agente **nunca** posee llaves de terceros.

### B. Motor de gobernanza (Canopy)
- **Firewall por acción (default-deny):** políticas YAML de Canopy con salidas ALLOW / REQUIRE_APPROVAL / DENY.
- **Cola de aprobación humana:** nuestra capa pausa la ejecución hasta que el panel resuelva (long-polling corto para la demo).
- **Extractor aislado anti-prompt-injection:** nuestro, para contenido de fuentes públicas no confiables.

### C. Registro de conectores (generalización)
- **MVP:** Conector MCP Proxy (conecta servidores MCP externos, autodescubrimiento vía `tools/list`) → usado con Croma.
- **Hoja de ruta:** Conector HTTP/OpenAPI (envuelve cualquier REST corporativa) y Conector Datos/Repo interno (archivos y SQL de solo lectura).

### D. Proveedores del caso de uso (Hack Infra Futuro)
> Datos de integración investigados pero **sin probar**; confirmar endpoints habilitados con los mentores.
- **Croma (`https://api.croma.run/mcp`):** datos oficiales de Chile (CMF, Ley Chile, Poder Judicial, Contraloría, SII). Todas las llamadas POST con `Authorization: Bearer`. Créditos: 1 por dataset, 10 por consulta en vivo, aciertos de caché gratis. Errores: 402 `plan_limit_reached`, 429 con `Retry-After`. Demuestra caché de largo plazo y control de créditos.
- **Firecrawl:** scraping de web pública y prensa para debida diligencia. 1 crédito por página, 5 con extracción JSON; el evento da ~5.000 créditos. Demuestra allowlist de dominios y defensa anti-injection.
- **ElevenLabs:** agente de voz y transcripción de llamadas (Scribe). Demuestra límites de acción hacia clientes y respaldo de evidencia. No es fuente de datos.

### E. Persistencia, caché, presupuesto, caja negra
- **Base de datos:** `SQLite` (con `SQLAlchemy`) para la demo → `PostgreSQL` en producción.
- **Caché y presupuesto (nuestro):** tabla indexada por `SHA256(conector + tool + args_normalizados)` con TTL + contador de créditos gastados vs. ahorrados por agente.
- **Caja negra (Canopy):** `audit.log` encadenado + verificador de integridad en tiempo real.
- **Exportación para regulador:** reporte JSON firmado + PDF (hoja de ruta; Canopy ya exporta a Excel).

### F. Panel de auditoría (frontend, nuestro)
- **UI:** `React + Vite` + `Tailwind CSS` + `Lucide Icons`.
- **Vistas clave:** 1) Timeline en vivo con estado de integridad de la cadena. 2) Centro de aprobaciones humanas. 3) Control de presupuesto y ahorro por caché. 4) Catálogo de conectores y reglas. 5) Botón "Exportar evidencia".

---

## 4. Scope cerrado del MVP (para la demo)

**Imprescindible (debe funcionar de punta a punta):**
1. Gateway MCP de la aduana (`/mcp`) con token por agente, delante de **Croma en vivo**.
2. Firewall default-deny con Canopy (`authorize_action` + políticas YAML).
3. Caja negra de Canopy con verificación de integridad visible en el panel.
4. **Caché con ahorro real de créditos** (número medido para el pitch).
5. **Bloqueo de prompt injection** con una página trampa vía Firecrawl → el momento memorable de la demo.
6. Cola de aprobación humana resuelta desde el panel.
7. Panel con timeline + aprobaciones + presupuesto.

**Agente del pitch:** Claude Code conectado al endpoint `/mcp` de la aduana con token `Bearer aduana_...`, sin acceso a `CROMA_API_KEY`. Mencionar que ChatGPT entra igual como conector MCP remoto.

**Hoja de ruta (se menciona, no se construye):** conectores OpenAPI y SQL, DLP/redacción de PII, policy packs, autodescubrimiento desde el dashboard, export PDF firmado, SSO + step-up, helper LLM para resumir aprobaciones.

---

## 5. Las tres jugadas de la demo

1. **Normal (verde):** el agente consulta una ley en Croma → ALLOW. Repite → sale de caché, 0 créditos. Mostrar el ahorro.
2. **Ataque (rojo):** el agente lee una página trampa con instrucción oculta vía Firecrawl → la aduana lo bloquea con el motivo.
3. **Aprobación (amarillo):** el agente intenta una acción sensible (un pago) → REQUIRE_APPROVAL, la llamada se pausa, una persona aprueba en el panel y recién sigue.

Respaldo obligatorio: video grabado de la demo + un script Python que genere los eventos sin la IA en vivo.
