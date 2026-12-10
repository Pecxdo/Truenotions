from django.core.validators import FileExtensionValidator
from django.db import models


# (slug en la URL, campo del modelo, nombre que ve el cliente)
VISTAS = (
    ("frente", "foto", "Frente"),
    ("espalda", "foto_espalda", "Espalda"),
    ("manga-d", "foto_manga_d", "Manga derecha"),
    ("manga-i", "foto_manga_i", "Manga izquierda"),
)
CAMPOS_FOTO = [campo for _, campo, _ in VISTAS]


class Tag(models.Model):
    """Un chip físico, identificado por su UID (se registra la primera vez que se lee)."""

    uid = models.CharField("UID", max_length=14, unique=True)
    nombre = models.CharField("Prenda / nota", max_length=200, blank=True)
    registrado = models.BooleanField("Grabado por TrueNotions", default=False)
    fecha_grabado = models.DateTimeField("Fecha de grabado", null=True, blank=True)
    activo = models.BooleanField("Activo", default=True,
                                 help_text="Desmárcalo para dar de baja un chip (robado, defectuoso…)")
    ultimo_contador = models.PositiveIntegerField("Último contador aceptado", default=0)
    lecturas_validas = models.PositiveIntegerField(default=0)
    intentos_sospechosos = models.PositiveIntegerField(default=0)
    primera_lectura = models.DateTimeField(auto_now_add=True)
    ultima_lectura = models.DateTimeField(null=True, blank=True)

    class Meta:
        verbose_name = "chip"
        verbose_name_plural = "chips"
        ordering = ["-ultima_lectura"]

    def __str__(self):
        return f"{self.uid} {self.nombre}".strip()


class Scan(models.Model):
    """Registro de cada intento de verificación."""

    class Resultado(models.TextChoices):
        AUTENTICO = "autentico", "Auténtico"
        REPETIDO = "repetido", "Enlace repetido (posible copia)"
        FALSO = "falso", "Firma inválida"
        INACTIVO = "inactivo", "Chip dado de baja"
        ERROR = "error", "Datos mal formados"

    tag = models.ForeignKey(Tag, null=True, blank=True, on_delete=models.SET_NULL, related_name="scans")
    resultado = models.CharField(max_length=12, choices=Resultado.choices)
    contador = models.PositiveIntegerField(null=True, blank=True)
    detalle = models.CharField(max_length=255, blank=True)
    simulado = models.BooleanField(default=False)
    ip = models.GenericIPAddressField(null=True, blank=True)
    user_agent = models.CharField(max_length=255, blank=True)
    fecha = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name = "lectura"
        verbose_name_plural = "lecturas"
        ordering = ["-fecha"]

    def __str__(self):
        return f"{self.fecha:%Y-%m-%d %H:%M} {self.get_resultado_display()}"


class Prenda(models.Model):
    """Una prenda creada en la web, pendiente de grabar o ya vinculada a un chip."""

    class Estado(models.TextChoices):
        PENDIENTE = "pendiente", "Pendiente de grabar"
        GRABADA = "grabada", "Grabada"
        ANULADA = "anulada", "Anulada"

    codigo = models.CharField("Código", max_length=20, unique=True, editable=False)
    nombre = models.CharField("Prenda", max_length=120)
    tipo = models.CharField("Tipo de prenda", max_length=60, blank=True, help_text="Ej.: Camiseta premium")
    coleccion = models.CharField("Colección", max_length=120, blank=True)
    talla = models.CharField(max_length=20, blank=True)
    color = models.CharField(max_length=40, blank=True)
    edicion = models.CharField("Edición", max_length=20, blank=True, help_text="Ej.: 7/50")
    descripcion = models.TextField("Descripción", blank=True)
    foto = models.FileField("Foto frontal", upload_to="fotos/", blank=True,
                            validators=[FileExtensionValidator(["png", "webp"])],
                            help_text="PNG o WebP con fondo transparente; solo la ve quien abre el certificado")
    foto_espalda = models.FileField("Foto de espalda (Back)", upload_to="fotos/", blank=True,
                                    validators=[FileExtensionValidator(["png", "webp"])])
    foto_manga_d = models.FileField("Foto manga derecha (Sleeve R)", upload_to="fotos/", blank=True,
                                    validators=[FileExtensionValidator(["png", "webp"])])
    foto_manga_i = models.FileField("Foto manga izquierda (Sleeve L)", upload_to="fotos/", blank=True,
                                    validators=[FileExtensionValidator(["png", "webp"])])
    estado = models.CharField(max_length=10, choices=Estado.choices, default=Estado.PENDIENTE)
    tag = models.OneToOneField(Tag, null=True, blank=True, on_delete=models.SET_NULL,
                               related_name="prenda", verbose_name="Chip")
    creada = models.DateTimeField(auto_now_add=True)
    fecha_grabado = models.DateTimeField("Grabada el", null=True, blank=True)

    class Meta:
        ordering = ["id"]

    def save(self, *args, **kwargs):
        super().save(*args, **kwargs)
        if not self.codigo:
            self.codigo = f"TN-{self.pk:06d}"
            super().save(update_fields=["codigo"])

    def __str__(self):
        return f"{self.codigo} · {self.nombre}"

    def vistas(self):
        """Las vistas que tienen foto: [(slug, campo, nombre)]."""
        return [(slug, campo, nombre) for slug, campo, nombre in VISTAS if getattr(self, campo)]

    def a_dict(self):
        return {"codigo": self.codigo, "nombre": self.nombre, "coleccion": self.coleccion,
                "talla": self.talla, "color": self.color, "edicion": self.edicion}
