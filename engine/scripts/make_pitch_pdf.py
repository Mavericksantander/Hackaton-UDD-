"""Genera docs/pitch_frases.pdf. Regenerar: uv run --group docs python scripts/make_pitch_pdf.py"""
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

OUT = Path(__file__).resolve().parents[2] / "docs" / "pitch_frases.pdf"
INK, MUTED, VIOLET = colors.HexColor("#1a1a2e"), colors.HexColor("#5b5b73"), colors.HexColor("#5b3df5")
GREEN, RED, AMBER = colors.HexColor("#1b8a4b"), colors.HexColor("#c62f3b"), colors.HexColor("#b7791f")

H1 = ParagraphStyle("h1", fontName="Helvetica-Bold", fontSize=22, leading=26, textColor=INK, spaceAfter=2)
SUB = ParagraphStyle("sub", fontName="Helvetica", fontSize=10.5, leading=14, textColor=MUTED, spaceAfter=8)
H2 = ParagraphStyle("h2", fontName="Helvetica-Bold", fontSize=12.5, leading=16, textColor=VIOLET, spaceBefore=10, spaceAfter=4)
Q = ParagraphStyle("q", fontName="Helvetica-Oblique", fontSize=11.5, leading=16, textColor=INK, leftIndent=8, spaceAfter=4)
B = ParagraphStyle("b", fontName="Helvetica", fontSize=10, leading=14, textColor=INK, spaceAfter=3)
NOTE = ParagraphStyle("n", fontName="Helvetica", fontSize=8.8, leading=12, textColor=MUTED)


def quote(t):
    return Paragraph(f"“{t}”", Q)


def play(color, name, say, show):
    t = Table([[Paragraph(f'<font color="{color.hexval()}"><b>{name}</b></font>', B),
                Paragraph(f"<b>Di:</b> {say}<br/><b>Muestra:</b> {show}", B)]], colWidths=[28 * mm, 142 * mm])
    t.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("LINEBEFORE", (0, 0), (0, 0), 3, color),
                           ("LEFTPADDING", (0, 0), (-1, -1), 6), ("BOTTOMPADDING", (0, 0), (-1, -1), 5)]))
    return t


s = [
    Paragraph("Aduana para Agentes — frases de pitch", H1),
    Paragraph("Hack Infra Futuro · Infraestructura y Dev Tools · guion de 90 segundos + respuestas por criterio de la rúbrica", SUB),

    Paragraph("1 · Apertura (10 s)", H2),
    quote("Hoy cualquier empresa le da a un agente de IA acceso a sus APIs, sus datos y sus pagos. Y nadie puede responder: ¿qué hizo?, ¿cuánto costó?, ¿puedo demostrarlo?"),
    quote("Nuestra idea cabe en una frase: el agente nunca tiene las llaves. La aduana sí."),

    Paragraph("2 · Problema y cliente (10 s)", H2),
    quote("Un banco o una fintech no puede decirle a la CMF “confíe en el agente”. Necesita trazabilidad, mínimo privilegio y una persona que apruebe lo sensible."),

    Paragraph("3 · Demo en tres jugadas (60 s)", H2),
    play(GREEN, "VERDE", "“Primera consulta a Croma: diez créditos. La repito: cero. El caché ya nos ahorró plata real.”",
         "timeline en verde, contador de créditos gastados vs. ahorrados."),
    Spacer(1, 3),
    play(RED, "ROJO", "“Ahora el ataque: una página con una instrucción oculta que le ordena al agente filtrar credenciales. La aduana la detecta y la bloquea antes de que llegue al modelo.”",
         "evento rojo con el motivo exacto; el contenido hostil nunca aparece en la respuesta."),
    Spacer(1, 3),
    play(AMBER, "AMARILLO", "“Una línea de crédito de 1.500 UF. El agente queda esperando de verdad. Una persona aprueba en el panel y recién entonces sigue. Y si pide 9.500 UF, ni siquiera llega a aprobación.”",
         "llamada pausada → clic en Aprobar → el agente recibe el folio."),

    Paragraph("4 · Caja negra (10 s)", H2),
    quote("Cada decisión queda en una cadena de hashes. Si alguien edita un solo registro, la verificación se rompe y lo muestra. Es la evidencia que el regulador puede revisar."),

    *[
        Paragraph("5 · Una frase por criterio de la rúbrica", H2),
        Paragraph("<b>Impacto (35%) — ¿cuánto mejora la vida de las personas?</b>", B),
        quote("Detrás de cada consulta hay datos y plata de clientes reales. Con la aduana, una IA no puede filtrar sus datos ni mover su dinero sin que quede registro y una persona lo apruebe."),
        Paragraph("<b>Creatividad (25%) — ¿novedoso o copia?</b>", B),
        quote("Un gateway MCP genérico solo enruta. Nosotros sumamos lo que un regulado necesita: caja negra verificable, presupuesto con caché y aprobación humana con pausa real, todo detrás de un solo MCP."),
        Paragraph("<b>Funcionalidad (25%) — ¿funciona de principio a fin?</b>", B),
        quote("No es una maqueta: Claude Code se conecta por MCP con un token propio, y lo que ven en pantalla es el flujo real, con pruebas automáticas de las tres jugadas."),
        Paragraph("<b>Complejidad técnica (15%) — ¿capa superficial o sistema real?</b>", B),
        quote("Servidor MCP propio con identidad por agente, bóveda de credenciales, firewall default-deny con límites por argumento, pausa real de aprobaciones, filtro anti-injection y caché con presupuesto. Reusamos Canopy, nuestra librería open source, como motor de decisión y auditoría."),
    ],

    Paragraph("6 · Cierre (10 s)", H2),
    quote("Los agentes ya están en las empresas. Lo que falta es control. Aduana para Agentes: que la IA haga el trabajo, y que las llaves y la última palabra sigan siendo de las personas."),

    Paragraph("7 · Preguntas probables del jurado", H2),
    Paragraph("<b>¿Por qué Canopy?</b> Es nuestra librería open source (Apache 2.0): no reinventamos el motor de decisión ni la cadena de hashes; construimos encima lo nuevo, la aduana MCP, la bóveda, el caché y el filtro. Lo declaramos abiertamente.", B),
    Paragraph("<b>¿Es un sandbox?</b> No, y lo decimos: es autorización. Controlamos todo lo que pasa por la aduana; se combina con contención en el entorno del agente.", B),
    Paragraph("<b>¿Detecta toda prompt injection?</b> No: hoy son heurísticas más aislamiento (nada hostil llega al modelo). Hoja de ruta: extracción a esquema con un modelo aislado.", B),
    Paragraph("<b>¿Funciona con ChatGPT u otras IA?</b> Cualquier cliente que hable MCP remoto entra igual; con Claude Code lo mostramos en vivo.", B),
    Paragraph("<b>¿Cómo escala a un banco?</b> SQLite pasa a PostgreSQL, tokens por agente revocables, SSO con roles para el panel y export firmado para el regulador (hoja de ruta).", B),

    Spacer(1, 6),
    Paragraph("<b>Antes de subir al escenario:</b> las cifras de ahorro (10 → 0 créditos) vienen de la demo simulada; "
              "repítanlas con Croma en vivo y reemplacen por el número medido. No afirmen cobertura de Croma que no hayan probado "
              "(no cubre vehículos, causas por empresa ni registro de empresas).", NOTE),
]

OUT.parent.mkdir(parents=True, exist_ok=True)
SimpleDocTemplate(str(OUT), pagesize=A4, leftMargin=20 * mm, rightMargin=20 * mm, topMargin=16 * mm, bottomMargin=14 * mm,
                  title="Aduana para Agentes — frases de pitch", author="Equipo Aduana").build(s)
print(OUT)
