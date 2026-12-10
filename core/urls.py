from django.contrib import admin
from django.urls import path

from verify import views

admin.site.site_header = "TrueNotions · Panel de verificación"
admin.site.site_title = "TrueNotions"
admin.site.index_title = "Chips y lecturas"

urlpatterns = [
    path("", views.inicio, name="inicio"),
    path("v", views.verificar_corto, name="verificar"),
    path("tag", views.verificar_compat, name="verificar_compat"),
    path("c/<str:token>", views.certificado, name="certificado"),
    path("c/<str:token>/foto/<slug:vista>", views.certificado_foto, name="certificado_foto"),
    path("favicon.svg", views.favicon, name="favicon"),
    path("plantilla", views.plantilla, name="plantilla"),
    path("simulador", views.simulador, name="simulador"),
    path("salud", views.salud, name="salud"),
    path("api/estado", views.api_estado, name="api_estado"),
    path("api/registrar", views.api_registrar, name="api_registrar"),
    path("api/pendientes", views.api_pendientes, name="api_pendientes"),
    path("api/vincular", views.api_vincular, name="api_vincular"),
    path("api/liberar", views.api_liberar, name="api_liberar"),
    path("prendas", views.prendas, name="prendas"),
    path("prendas/<int:pk>/foto", views.prenda_foto, name="prenda_foto"),
    path("panel/", admin.site.urls),
]
