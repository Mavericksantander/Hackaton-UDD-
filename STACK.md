# Aduana para Agentes — Stack Tecnológico y Arquitectura Base

> **Propósito:** Capa única de firewall, bóveda de credenciales, control de presupuesto/caché y caja negra verificable (hash-chain) entre cualquier agente de IA y las herramientas reales de una empresa.

---

## 1. Resumen de las 2 Opciones de Stack

Durante el diseño evaluamos dos caminos viables para construir el MVP:

### Opción A (Seleccionada): Monolito Full-Stack en TypeScript
Un único servidor y repositorio donde conviven la puerta MCP, el motor de reglas, la caja negra y el panel web.
- **Runtime & Gestor de paquetes:** `Bun` (instalado en el entorno, soporte nativo para TypeScript y SQLite).
- **Framework Full-Stack:** `Next.js` (App Router) + `TypeScript`.
- **Motor de Gobernanza Nativo:** Pipeline determinista en TypeScript (`ALLOW | DENY | REQUIRE_APPROVAL`) y ledger inmutable encadenado con `SHA-256` (`prev_hash -> hash`).

### Opción B: Backend Python (FastAPI) + Frontend Web
Dos servicios locales comunicados por HTTP/SSE separando API y panel visual.
- **Backend / Aduana:** `Python 3.11+` + `uv` + `FastAPI` + SDK oficial `mcp` de Python.
- **Frontend / Panel:** `Next.js` o `React + Vite` consumiendo la API de FastAPI.

---

## 2. Herramientas y Librerías por Capa

### A. Puerta de Entrada Multi-IA (Protocolo & API)
- **Servidor MCP Remoto (`/api/mcp`):**
  - En TS: `@modelcontextprotocol/sdk` usando `WebStandardStreamableHTTPServerTransport`.
  - En Python: `mcp` SDK (`FastMCP` sobre Streamable HTTP / SSE).
- **Endpoint REST / Hooks (`/api/v1/execute`):** Para agentes propios o hooks pre-ejecución de Claude Code.
- **Validación de esquemas:** `Zod` (TS) o `Pydantic` (Python) para validar argumentos antes de evaluar políticas.
- **Autenticación de Agentes:** Tokens propios por agente (`Authorization: Bearer aduana_...`), revocables en 1 clic. El agente **nunca** posee llaves de terceros.

### B. Motor de Gobernanza, Seguridad y Sanitización
- **Firewall por Acción (Default-Deny):** Reglas declarativas por `(agente, herramienta, argumentos)` con tres salidas: `ALLOW`, `REQUIRE_APPROVAL`, `DENY`.
- **Cola de Aprobación Humana:** Pausa de ejecución (long-polling corto para demo o ticket asíncrono `check_approval`) resuelta desde el Panel.
- **Filtro DLP (Data Loss Prevention):** Redacción de salida para ocultar secretos (`API keys`, `JWT`, `DB URIs`) y PII (`RUT`, `emails`) antes de responder al modelo.
- **Extractor Aislado Anti-Prompt-Injection:** Sanitización + extracción a esquema JSON estricto (o LLM pequeño sin herramientas) para contenido proveniente de fuentes públicas no confiables.

### C. Registro Generalizado de Conectores (Cualquier herramienta empresarial)
Tres adaptadores universales configurados mediante fichas declarativas (*Policy Packs* o autodescubrimiento):
1. **Conector MCP Proxy:** Conecta servidores MCP externos (autodescubrimiento vía `tools/list`).
2. **Conector HTTP / OpenAPI:** Envuelve cualquier API REST corporativa o SaaS (autodescubrimiento vía Swagger/OpenAPI).
3. **Conector Datos / Repo Interno:** Acceso controlado a archivos, repositorios o consultas SQL de solo lectura.

### D. Proveedores del Caso de Uso (Hack Infra Futuro)
- **Croma (`https://api.croma.run/mcp`):** Datos oficiales de Chile (CMF, Ley Chile, Poder Judicial, Contraloría, SII). Demuestra **caché de largo plazo** y **control de créditos** (10 créditos/consulta en vivo).
- **Firecrawl (`@mendable/firecrawl-js` o REST API):** Scraping de web pública y prensa para debida diligencia. Demuestra **allowlist de dominios** y **defensa anti-prompt-injection** (1–5 créditos).
- **ElevenLabs (`@elevenlabs/elevenlabs-js` o REST API):** Agente de voz y transcripción de llamadas (*Scribe*). Demuestra **límites de acción hacia clientes** y **respaldo de evidencia**.

### E. Persistencia, Caché, Presupuesto y Caja Negra
- **Base de Datos:** `SQLite` (`bun:sqlite` / `Drizzle ORM` en TS, o `SQLite` / `SQLAlchemy` en Python). Cero infraestructura externa para la demo, fácil migración a `PostgreSQL`.
- **Caché y Presupuesto:** Tabla de caché indexada por `SHA256(conector + tool + args_normalizados)` con `TTL` configurable + contador atómico de créditos gastados vs. ahorrados por agente.
- **Caja Negra Verificable (Hash Chain):**
  - `node:crypto` o `hashlib` (`SHA-256`) encadenando cada decisión: `hash = SHA256(prev_hash + payload_canónico)`.
  - Verificador de integridad en tiempo real que detecta cualquier edición manual en la base de datos.
- **Exportación para Regulador (CMF / Auditoría):** Generación de reporte en **JSON firmado** y **PDF** (`jspdf` / `pdfkit`).

### F. Panel de Auditoría y Gobierno (Frontend)
- **UI:** `Tailwind CSS` + `shadcn/ui` + `Lucide Icons`.
- **Vistas clave:**
  1. **Timeline en vivo** con estado de integridad de la cadena de hashes.
  2. **Centro de aprobaciones humanas** (Aprobar / Rechazar acciones sensibles en vivo).
  3. **Control de presupuesto y ahorro por caché** por agente.
  4. **Catálogo de conectores y reglas** (activar *Policy Packs*, pegar URL MCP/OpenAPI, revocar tokens).
  5. **Botón "Exportar Evidencia"** en 1 clic.

---

## 3. Scope Cerrado del MVP (Definición para la Demo)

1. **Stack Definitivo:** Monolito `Next.js (App Router) + TypeScript` corriendo sobre `Bun`, con `SQLite` local, cadena de hashes (`SHA-256`) y pipeline de decisión (`ALLOW | REQUIRE_APPROVAL | DENY`).
2. **Proveedor Real Principal:** **Croma API en vivo** (`https://api.croma.run/mcp`) enfocado en datos oficiales de Chile (CMF, Ley Chile, Poder Judicial, Contraloría, SII) para demostrar firewall por acción, caché con ahorro real de créditos (10 créd./consulta) y topes de presupuesto.
3. **Agente en el Pitch:** **Claude Code / Antigravity** conectado directamente al endpoint `/api/mcp` de la Aduana usando un token propio de agente (`Bearer aduana_...`), sin tener acceso a `CROMA_API_KEY`.
4. **Generalización de Herramientas:** Combinación de **Policy Packs pre-cargados** (ej. *Pack Fintech Chile / Croma*, *Pack Herramienta Interna*) + **Autodescubrimiento MCP** desde el Dashboard (pegar una URL MCP, listar sus tools automáticamente y elegir cuáles permitir, bloquear o exigir aprobación humana).

