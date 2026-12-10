"""Optimiza las fotos de las prendas: la página solo las muestra a ~230 px, así que se guardan pequeñas, en WebP."""
import os
from io import BytesIO

from django.core.exceptions import ValidationError
from django.core.files.base import ContentFile

MAX_LADO = (900, 1100)   # ancho x alto máximos (≈3x lo que se ve en pantalla)
CALIDAD = 82


def _pil():
    try:
        from PIL import Image
    except ImportError:          # sin Pillow la foto se guarda tal cual
        return None
    Image.MAX_IMAGE_PIXELS = 40_000_000   # evita "bombas" de descompresión
    return Image


def optimizar(f):
    """Devuelve un ContentFile WebP reducido (con transparencia). Lanza ValidationError si no se puede leer."""
    Image = _pil()
    if Image is None:
        return f
    try:
        im = Image.open(f)
        im.load()
    except Exception:
        raise ValidationError("No se pudo leer la imagen: el archivo está dañado.")
    im.thumbnail(MAX_LADO, Image.LANCZOS)
    if im.mode not in ("RGB", "RGBA"):
        im = im.convert("RGBA")
    buf = BytesIO()
    im.save(buf, "WEBP", quality=CALIDAD, method=6)
    return ContentFile(buf.getvalue(), name=os.path.splitext(os.path.basename(f.name))[0] + ".webp")


def ya_optimizada(ruta) -> bool:
    Image = _pil()
    if Image is None:
        return True
    try:
        with Image.open(ruta) as im:
            return im.format == "WEBP" and im.width <= MAX_LADO[0] and im.height <= MAX_LADO[1]
    except Exception:
        return True   # no tocar lo que no se puede leer
