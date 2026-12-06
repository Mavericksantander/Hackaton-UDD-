# Resumen ejecutivo — Aduana para agentes
**Hack Infra Futuro · Día 1 (sábado 5 dic. 2026)**

## Qué es
Una capa única que se pone entre los agentes de IA (Claude Code, ChatGPT, agentes propios) y las herramientas reales de una empresa. La aduana identifica al agente, permite / pide aprobación / bloquea cada acción según reglas fijas, controla el gasto con caché y presupuesto, y deja todo registrado en una caja negra verificable. La idea en una frase: **el agente nunca tiene las llaves; la aduana sí.**

## Problema y cliente
Las empresas ya conectaron agentes de IA a sus APIs, datos y pagos, pero perdieron el control: no saben qué hace el agente, no pueden auditarlo ni repetir un error, y el costo de las APIs se dispara. El foco son las **empresas reguladas** (fintech, bancos, seguros), que por norma deben demostrar trazabilidad, mínimo privilegio y aprobación humana. Lo usa el desarrollador; lo aprueba el jefe de tecnología o cumplimiento.

## Decisiones clave de hoy
- **Track:** Infraestructura y Dev Tools.
- **Arquitectura:** monolito modular en Python (FastAPI), no microservicios.
- **Stack:** se reusa **Canopy** (`canopy-runtime`, Python, Apache 2.0) como motor de autorización y caja negra, y se construye encima la **aduana MCP**. Se descartó reescribir todo en TypeScript.
- **Reparto:** Canopy aporta el motor de decisión, las reglas YAML y el log verificable. Nosotros construimos la capa MCP, la bóveda de credenciales, el caché/presupuesto, el filtro anti-injection y el panel.
- **Demo:** Claude Code conectado al gateway de la aduana con un token propio, sin acceso a la llave de Croma.

## Cómo se ve la demo (90 s)
Pantalla partida: el agente a un lado, el panel al otro. Tres jugadas: una consulta normal a Croma (verde, con ahorro por caché), un ataque de página trampa bloqueado (rojo, el momento memorable) y un pago que espera aprobación humana (amarillo).

## Valor para el jurado (según la rúbrica)
- **Impacto (35%):** que la IA no pueda causar daño con datos y plata de clientes.
- **Creatividad (25%):** no es solo control de permisos; suma caja negra, presupuesto y capa MCP multi-IA.
- **Funcionalidad (25%):** un flujo real de punta a punta, con número de créditos ahorrados medido.
- **Complejidad técnica (15%):** gateway MCP real, registro encadenado verificable, mínimo privilegio.

## Estado al cierre del día
- Arquitectura y stack definidos; documento de contexto listo para el agente de código.
- Panel en prototipo (direcciones visuales en iteración con el agente de diseño).
- Núcleo apoyado en Canopy, pendiente de cablear al gateway MCP y a Croma.

## Pendientes y riesgos a confirmar
- **Reglas del evento:** confirmar con mentores que se puede usar Canopy (librería pública del equipo) y declararlo con transparencia al jurado.
- **Croma:** confirmar qué endpoints están habilitados para el evento; no cubre vehículos, causas por empresa ni registro de empresas; sin fuente clara para salud (no prometerlo).
- **ChatGPT:** verificar si el plan permite conector MCP remoto; si no, se demuestra con un script.
- **Enforcement honesto:** la aduana controla lo que pasa por ella; es autorización, no sandboxing.

## Próximos pasos (día 2)
Cablear el gateway MCP a Canopy y a Croma, el caché y el bloqueo de injection, conectar el panel a eventos reales, medir números para el pitch y grabar el video de respaldo. Congelar funciones de madrugada y ensayar la presentación tres veces antes de las 13:00.
