from django.core.management.base import BaseCommand

from verify.imagenes import optimizar, estado_archivo
from verify.models import CAMPOS_FOTO, Prenda


class Command(BaseCommand):
    help = ("Reduce y convierte a WebP las fotos de prendas ya subidas (es seguro repetirlo). "
            "Las de más de 12 megapíxeles se saltan: hay que volver a subirlas más pequeñas.")

    def handle(self, *args, **opts):
        hechas = {}   # ruta vieja -> ruta nueva (varias prendas comparten archivo)
        for campo in CAMPOS_FOTO:
            for p in Prenda.objects.exclude(**{campo: ""}):
                archivo = getattr(p, campo)
                vieja = archivo.name
                if vieja in hechas:
                    if hechas[vieja] != vieja:
                        Prenda.objects.filter(pk=p.pk).update(**{campo: hechas[vieja]})
                    continue
                try:
                    estado = estado_archivo(archivo.path)
                    if estado != "pendiente":
                        hechas[vieja] = vieja
                        if estado == "grande":
                            self.stderr.write(f"{p.codigo}: {vieja} es demasiado grande; vuelve a subirla reducida.")
                        continue
                    with archivo.open("rb") as f:
                        nuevo = optimizar(f)
                    nombre = archivo.storage.save("fotos/" + nuevo.name, nuevo)
                except Exception as exc:                  # una foto rota no debe impedir arrancar
                    self.stderr.write(f"{p.codigo}: no se pudo optimizar {campo} ({exc})")
                    hechas[vieja] = vieja
                    continue
                hechas[vieja] = nombre
                Prenda.objects.filter(**{campo: vieja}).update(**{campo: nombre})
                archivo.storage.delete(vieja)
                self.stdout.write(f"Foto optimizada: {vieja} -> {nombre}")
