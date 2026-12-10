"""
Emblema de TrueNotions: la roseta con el check. Un solo componente con dos caras:

  animado=True   Sello de la página del certificado (naranja, animado por CSS; ver resultado.html).
  animado=False  Logo de marca, estático (tinta + naranja). También es el favicon.
"""
from django.utils.safestring import mark_safe

TINTA, NARANJA = "#111111", "#FF5A1F"

# Glifos blancos del centro del sello. Solo la lectura auténtica lleva el check de la marca.
_GLIFOS = {
    "autentica": "M-8 0 L-2.5 5.5 L8.5 -6",
    "usado": "M0 -8 V0 L6 4",          # reloj
    "caducado": "M0 -8 V0 L6 4",
    "falsa": "M-6 -6 L6 6 M6 -6 L-6 6",
    "baja": "M-7 0 H7",
}


def _roseta(n, rx, ry, paso, color, grosor, clase=""):
    elipses = "".join(f'<ellipse rx="{rx}" ry="{ry}" transform="rotate({i * paso})"/>' for i in range(n))
    return f'<g class="{clase}" fill="none" stroke="{color}" stroke-width="{grosor}">{elipses}</g>'


def svg(tamano=28, animado=False, estado="autentica", xmlns=False):
    ns = ' xmlns="http://www.w3.org/2000/svg"' if xmlns else ""
    base = f'<svg{ns} viewBox="-50 -50 100 100" width="{tamano}" height="{tamano}" overflow="visible" aria-hidden="true" focusable="false">'
    if animado:
        glifo = _GLIFOS.get(estado, _GLIFOS["falsa"])
        return (base + _roseta(12, 46, 15, 15, NARANJA, 0.5, "rosa")
                + f'<circle r="48.5" fill="none" stroke="{NARANJA}" stroke-width="0.6" stroke-dasharray="1 2.2"/>'
                + f'<circle class="pop" r="18" fill="{TINTA}"/>'
                + f'<path class="trazo" d="{glifo}" fill="none" stroke="#FFFFFF" stroke-width="3.4" '
                  'stroke-linecap="round" stroke-linejoin="round"/></svg>')
    grosor = round(max(0.6, 110 / tamano), 2)   # que la roseta no desaparezca en tamaños pequeños
    return (base + _roseta(12, 46, 15, 15, TINTA, grosor)
            + f'<circle r="20" fill="{NARANJA}"/>'
            + '<path d="M-9 0 L-3 6 L9.5 -6.5" fill="none" stroke="#FFFFFF" stroke-width="4.2" '
              'stroke-linecap="round" stroke-linejoin="round"/></svg>')


def sello_html(tamano=92, estado="autentica"):
    """Sello animado con los dos anillos que laten (solo en la lectura auténtica)."""
    anillos = '<i class="anillo"></i><i class="anillo dos"></i>' if estado == "autentica" else ""
    return mark_safe(f'<div class="sello" style="width:{tamano}px;height:{tamano}px">{anillos}'
                     f'{svg(tamano, True, estado)}</div>')


def marca_agua():
    """Roseta grande y pálida de detrás de la prenda (gira muy despacio por CSS)."""
    return mark_safe('<svg class="marca" viewBox="-155 -155 310 310" width="330" height="330" aria-hidden="true" '
                     'focusable="false">' + _roseta(18, 140, 46, 10, "#FFC9B3", 0.7, "giro") + "</svg>")
