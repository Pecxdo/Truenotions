from django import template
from django.utils.safestring import mark_safe

from .. import emblema

register = template.Library()


@register.simple_tag
def tn_logo(tamano=28):
    """Logo de marca estático."""
    return mark_safe(emblema.svg(int(tamano), animado=False))


@register.simple_tag
def tn_sello(tamano=92, estado="autentica"):
    """Sello animado del certificado."""
    return emblema.sello_html(int(tamano), estado)


@register.simple_tag
def tn_marca_agua():
    return emblema.marca_agua()
