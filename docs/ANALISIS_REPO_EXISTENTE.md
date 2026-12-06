# Análisis de lo que ya estaba en `main` (commit 3474754)

Monolito Next.js 15 + TypeScript (la "Opción A" que `STACK-2.md` descartó). **No se modificó nada en `main`**; el motor Python vive en `engine/` como alternativa y el TS queda como referencia de producto.

## Lo que ya hace bien (y se usó como especificación)
Firewall default-deny con límites por argumento, caché por SHA-256, presupuesto por agente, DLP, ledger encadenado, aprobaciones, revocación, exportación firmada, 3 agentes de demo y un panel.

## Cambios sugeridos al código existente (no aplicados)
1. **Decidir un solo stack.** `STACK.md` (Opción A) contradice `STACK-2.md` (Opción B). Esta rama implementa B.
2. **README ≠ código:** dice `bun run dev` y `package.json` usa `next dev`; `db.ts` usa `node:sqlite` (Node 22+), no `bun:sqlite`.
3. **Nombre del paquete:** `croma-mcp-gateway` no coincide con el producto.
4. **No usa Canopy:** reimplementa política y ledger, justo lo que `STACK-2` quiere evitar.
5. **Secretos:** `ADUANA_SIGNING_SECRET` cae a un valor por defecto fijo en `src/lib/crypto-chain.ts`; debería fallar si falta. Los tokens de demo están en claro en el README (aceptable solo para demo).
6. **Sin tests.**

## Qué aporta `engine/` frente al TS
Canopy como motor de decisión y caja negra (`canopy-verify`), filtro anti-injection sobre contenido web (el TS solo hace DLP), pausa real de aprobaciones, tests de las 3 jugadas y script de respaldo sin IA. El TS aporta un panel ya hecho, que se puede apuntar a `/v1/admin/*`.
