"""Optimiza las fotos de las prendas: la página solo las muestra a ~230 px, así que se guardan pequeñas, en WebP."""
import os
from io import BytesIO

from django.core.exceptions import ValidationError
from django.core.files.base import ContentFile

MAX_LADO = (900, 1100)       # ancho x alto máximos (≈3x lo que se ve en pantalla)
MAX_PIXELES = 12_000_000     # ≈ 4000x3000. Decodificar más pondría en riesgo la memoria del hosting
CALIDAD = 82

MENSAJE_GRANDE = ("La imagen es demasiado grande (más de 12 megapíxeles). "
                  "Redúcela a unos 3000 px de ancho antes de subirla.")


def _pil():
    try:
        from PIL import Image
    except ImportError:          # sin Pillow la foto se guarda tal cual
        return None
    Image.MAX_IMAGE_PIXELS = MAX_PIXELES * 2   # Pillow avisa al superar este tope
    return Image


def demasiado_grande(im) -> bool:
    """Se mira solo la cabecera (Image.open es perezoso): no se decodifica nada."""
    return im.width * im.height > MAX_PIXELES


def optimizar(f):
    """Devuelve un ContentFile WebP reducido (con transparencia). Lanza ValidationError si no se puede."""
    Image = _pil()
    if Image is None:
        return f
    try:
        im = Image.open(f)
    except Exception:
        raise ValidationError("No se pudo leer la imagen: el archivo está dañado.")
    with im:
        if demasiado_grande(im):
            raise ValidationError(MENSAJE_GRANDE)
        try:
            im.load()
        except Exception:
            raise ValidationError("No se pudo leer la imagen: el archivo está dañado.")
        im.thumbnail(MAX_LADO, Image.LANCZOS)
        if im.mode not in ("RGB", "RGBA"):
            im = im.convert("RGBA")
        buf = BytesIO()
        im.save(buf, "WEBP", quality=CALIDAD, method=4)
    return ContentFile(buf.getvalue(), name=os.path.splitext(os.path.basename(f.name))[0] + ".webp")


def estado_archivo(ruta) -> str:
    """'ok' (ya optimizada o ilegible: no tocar), 'grande' (no se debe decodificar) o 'pendiente'."""
    Image = _pil()
    if Image is None:
        return "ok"
    try:
        with Image.open(ruta) as im:
            if demasiado_grande(im):
                return "grande"
            ok = im.format == "WEBP" and im.width <= MAX_LADO[0] and im.height <= MAX_LADO[1]
            return "ok" if ok else "pendiente"
    except Exception:
        return "ok"
