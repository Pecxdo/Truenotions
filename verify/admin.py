from django.contrib import admin

from .models import Prenda, Scan, Tag


class ScanInline(admin.TabularInline):
    model = Scan
    extra = 0
    can_delete = False
    fields = ("fecha", "resultado", "contador", "detalle", "ip", "simulado")
    readonly_fields = fields
    ordering = ("-fecha",)
    max_num = 0
    show_change_link = True


@admin.register(Tag)
class TagAdmin(admin.ModelAdmin):
    list_display = ("uid", "nombre", "registrado", "activo", "lecturas_validas", "intentos_sospechosos",
                    "ultimo_contador", "ultima_lectura")
    list_filter = ("activo", "registrado")
    search_fields = ("uid", "nombre")
    readonly_fields = ("uid", "ultimo_contador", "lecturas_validas", "intentos_sospechosos",
                       "primera_lectura", "ultima_lectura", "registrado", "fecha_grabado")
    inlines = [ScanInline]


@admin.register(Scan)
class ScanAdmin(admin.ModelAdmin):
    list_display = ("fecha", "resultado", "tag", "contador", "detalle", "ip", "simulado")
    list_filter = ("resultado", "simulado")
    search_fields = ("tag__uid", "ip", "detalle")
    readonly_fields = [f.name for f in Scan._meta.fields]

    def has_add_permission(self, request):
        return False


@admin.register(Prenda)
class PrendaAdmin(admin.ModelAdmin):
    list_display = ("codigo", "nombre", "coleccion", "talla", "edicion", "estado", "tag", "fecha_grabado")
    list_filter = ("estado", "coleccion")
    search_fields = ("codigo", "nombre", "coleccion", "tag__uid")
    readonly_fields = ("codigo", "tag", "fecha_grabado", "creada")
    actions = ["anular"]

    @admin.action(description="Anular las prendas seleccionadas (dar de baja su chip)")
    def anular(self, request, queryset):
        for p in queryset:
            if p.tag:
                p.tag.activo = False
                p.tag.save()
            p.estado = Prenda.Estado.ANULADA
            p.save()
