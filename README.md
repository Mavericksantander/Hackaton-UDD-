# Aduana para Agentes

**Firewall por acción, bóveda de credenciales, presupuesto/caché y caja negra verificable (`SHA-256`) entre agentes de IA y las herramientas reales de la empresa.**

> El agente nunca tiene las llaves. La Aduana sí. Todo lo que pasa queda registrado y es verificable.

---

## Cómo levantar el proyecto

1. Configura tus variables en `.env.local` (puedes copiar `.env.example`):
   ```env
   CROMA_MCP_URL=https://api.croma.run/mcp
   CROMA_API_KEY=croma_live_...
   ADUANA_SIGNING_SECRET=clave_firma_auditoria_min_16_chars
   ADUANA_ADMIN_KEY=clave_consola_admin_min_12_chars
   ```

2. Inicia el monolito (Panel Web + Servidor MCP `/api/mcp`):
   ```bash
   bun run dev
   ```

3. Abre el Panel de Auditoría en: `http://localhost:3000`

---

## Conectar Claude Code o Antigravity al MCP de la Aduana

Agrega esta configuración MCP apuntando a tu Aduana local (nota que el agente **solo recibe su token propio de Aduana**, jamás `CROMA_API_KEY`):

```json
{
  "mcpServers": {
    "aduana-empresa": {
      "url": "http://localhost:3000/api/mcp",
      "headers": {
        "Authorization": "Bearer aduana_fintech_01"
      }
    }
  }
}
```

### Tokens de Agentes pre-configurados para la Demo

| Agente | Token | Presupuesto | Permisos clave |
| :--- | :--- | :--- | :--- |
| **Agente Riesgo & Compliance** | `aduana_fintech_01` | `120` créd. | `ALLOW` en CMF, Ley Chile, SII y Ficha KYC (con DLP); `REQUIRE_APPROVAL` en líneas de crédito (`<= 5.000 UF`) y monitores. |
| **Agente Jurídico Corporativo** | `aduana_legal_02` | `80` créd. | `ALLOW` en Ley Chile, Corte Suprema (PJUD) y Contraloría; `DENY` en operaciones bancarias y CMF. |
| **Agente Externo Consultora** | `aduana_externo_15` | `15` créd. | Solo `cmf_sanctions_search`. Demuestra ahorro por caché (`0` créd.) y bloqueo automático al superar `15` créd. (`BUDGET_EXCEEDED`). |

---

## Guion sugerido para el Pitch en Vivo

1. **Consulta real en Croma + Ahorro por Caché:** Pide al agente buscar sanciones en la CMF (`cmf_sanctions_search`). La 1ª vez cobra `10` créditos; repítela y verás `CACHE_HIT` con `0` créditos y `+10` ahorrados.
2. **DLP + Anti-Prompt-Injection:** Ejecuta `fintech_customer_kyc` y muestra cómo la Aduana censura credenciales de BD, tarjetas y neutraliza un intento de *Prompt Injection* antes de responder al modelo.
3. **Aprobación Humana (`3b`):** Pide aprobar una línea de crédito de `1.500 UF` (`fintech_approve_credit_line`). El agente queda esperando visto bueno; apruébalo en vivo desde el Panel y el agente recibe el folio en el mismo turno.
4. **Firewall por Argumentos y Revocación (`3c`):** Intenta pedir `9.500 UF` (bloqueado por superar `5.000 UF`) o presiona **Revocar al instante** en el Panel para cortar al agente de inmediato.
5. **Prueba de Caja Negra Inmutable (`SHA-256`) y Evidencia CMF:** Presiona **Simular Adulteración DB** para demostrar cómo se detecta la rotura exacta en la cadena de hashes, restáurala y descarga el paquete firmado con **Exportar Evidencia CMF**.
