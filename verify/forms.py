from django import forms
from django.core.exceptions import ValidationError
from django.core.validators import FileExtensionValidator

from .imagenes import optimizar

MAX_FOTO = 5 * 1024 * 1024


def validar_foto(f):
    """Solo PNG o WebP reales (se comprueba el contenido, no solo la extensión) y de hasta 5 MB."""
    cabecera = f.read(12)
    f.seek(0)
    if not (cabecera.startswith(b"\x89PNG\r\n\x1a\n") or (cabecera[:4] == b"RIFF" and cabecera[8:12] == b"WEBP")):
        raise ValidationError("El archivo no es un PNG o WebP válido.")
    if f.size > MAX_FOTO:
        raise ValidationError("La foto pesa más de 5 MB.")


def campo_foto(**kw):
    return forms.FileField(validators=[FileExtensionValidator(["png", "webp"]), validar_foto],
                           widget=forms.ClearableFileInput(attrs={"accept": "image/png,image/webp"}), **kw)


class TandaForm(forms.Form):
    nombre = forms.CharField(label="Prenda", max_length=120,
                             widget=forms.TextInput(attrs={"placeholder": "Camiseta Ruta Negra"}))
    tipo = forms.CharField(label="Tipo de prenda", max_length=60, required=False,
                           widget=forms.TextInput(attrs={"placeholder": "Camiseta premium"}))
    coleccion = forms.CharField(label="Colección", max_length=120, required=False)
    talla = forms.CharField(max_length=20, required=False)
    color = forms.CharField(max_length=40, required=False)
    descripcion = forms.CharField(label="Descripción", required=False,
                                  widget=forms.Textarea(attrs={"rows": 2}))
    foto = campo_foto(label="Foto frontal (Front)", required=False,
                      help_text="PNG o WebP con fondo transparente (máx. 5 MB). Si creas una tanda, todas usan las mismas fotos.")
    foto_espalda = campo_foto(label="Foto de espalda (Back)", required=False)
    foto_manga_d = campo_foto(label="Foto manga derecha (Sleeve R)", required=False)
    foto_manga_i = campo_foto(label="Foto manga izquierda (Sleeve L)", required=False)
    cantidad = forms.IntegerField(label="Cantidad", min_value=1, max_value=500, initial=1,
                                  help_text="Si es más de 1 se numeran como edición limitada (1/N, 2/N…)")
    edicion = forms.CharField(label="Edición (si es 1 sola)", max_length=20, required=False)

    def _optimizada(self, campo):
        f = self.cleaned_data.get(campo)
        return optimizar(f) if f else f

    clean_foto = lambda self: self._optimizada("foto")  # noqa: E731
    clean_foto_espalda = lambda self: self._optimizada("foto_espalda")  # noqa: E731
    clean_foto_manga_d = lambda self: self._optimizada("foto_manga_d")  # noqa: E731
    clean_foto_manga_i = lambda self: self._optimizada("foto_manga_i")  # noqa: E731


class FotoForm(forms.Form):
    """Añade o cambia las fotos de una prenda: solo se tocan las vistas para las que se sube archivo."""
    foto = campo_foto(label="Frente (Front)", required=False)
    foto_espalda = campo_foto(label="Espalda (Back)", required=False)
    foto_manga_d = campo_foto(label="Manga derecha (Sleeve R)", required=False)
    foto_manga_i = campo_foto(label="Manga izquierda (Sleeve L)", required=False)
    todas = forms.BooleanField(label="Usarlas en todas las prendas con el mismo nombre y colección", required=False)

    def _optimizada(self, campo):
        f = self.cleaned_data.get(campo)
        return optimizar(f) if f else f

    clean_foto = lambda self: self._optimizada("foto")  # noqa: E731
    clean_foto_espalda = lambda self: self._optimizada("foto_espalda")  # noqa: E731
    clean_foto_manga_d = lambda self: self._optimizada("foto_manga_d")  # noqa: E731
    clean_foto_manga_i = lambda self: self._optimizada("foto_manga_i")  # noqa: E731

    def clean(self):
        data = super().clean()
        if not any(data.get(c) for c in ("foto", "foto_espalda", "foto_manga_d", "foto_manga_i")) and not self.errors:
            raise ValidationError("Elige al menos una foto.")
        return data
