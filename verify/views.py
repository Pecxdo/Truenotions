
from django.conf import settings
from django.db import transaction
from django.db.models import F
import hmac
import ipaddress
import json
import mimetypes
import re
import secrets

from django.core import signing
from django.http import FileResponse, Http404, HttpResponse, HttpResponseNotFound, HttpResponseRedirect, JsonResponse
from django.contrib import messages
from django.contrib.admin.views.decorators import staff_member_required
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST

from . import emblema, sdm
from .forms import FotoForm, TandaForm
from .models import CAMPOS_FOTO, VISTAS, Prenda, Scan, Tag

SIMULATED_UID = bytes.fromhex("04AABBCCDDEE01")


# Cabeceras de las que se puede sacar la IP del cliente, por orden de preferencia
_ORIGENES_IP = (
    ("CF-Connecting-IP", "HTTP_CF_CONNECTING_IP"),
    ("X-Real-IP", "HTTP_X_REAL_IP"),
    ("X-Forwarded-For", "HTTP_X_FORWARDED_FOR"),
    ("REMOTE_ADDR", "REMOTE_ADDR"),
)


def _client_ip(request):
    """(ip, origen): usa CF-Connecting-IP o X-Real-IP si llegan, antes que X-Forwarded-For.

    Ojo: cualquier cliente puede enviar esas cabeceras; solo son fiables si el proxy las pisa.
    El origen se guarda en el detalle de la lectura para poder comprobar qué envía el proxy.
    """
    for nombre, clave in _ORIGENES_IP:
        valor = request.META.get(clave, "").split(",")[0].strip()
        try:
            return str(ipaddress.ip_address(valor)), nombre
        except ValueError:
            continue
    return None, "ninguno"


def _url_mac_inputs(request, mac_param):
    """
    Si el chip se configuró con "MAC Input Offset = 7", la firma cubre la propia URL
    (sin https://) hasta justo antes del valor del cmac. La reconstruimos para comprobarla.
    """
    full = request.get_full_path()
    marker = f"{mac_param}="
    idx = full.rfind(marker)
    if idx < 0:
        return []
    path_part = full[: idx + len(marker)]
    hosts = {request.get_host()}
    fwd_host = request.META.get("HTTP_X_FORWARDED_HOST")
    if fwd_host:
        hosts.add(fwd_host.split(",")[0].strip())
    return [(h + path_part).encode() for h in hosts]


def _verify_and_record(request, picc_hex, mac_hex, mac_param, simulado=False):
    result = sdm.verify(
        picc_hex, mac_hex,
        settings.SDM_META_READ_KEY, settings.SDM_FILE_READ_KEY,
        url_mac_inputs=_url_mac_inputs(request, mac_param),
    )
    ip, origen_ip = _client_ip(request)
    scan = Scan(ip=ip, simulado=simulado, user_agent=request.META.get("HTTP_USER_AGENT", "")[:255])
    tag = None

    def con_origen(detalle):
        return f"{detalle} · IP vía {origen_ip}"[:255]

    if not result.valid:
        scan.resultado = Scan.Resultado.FALSO if result.picc else Scan.Resultado.ERROR
        scan.detalle = con_origen(result.error[:200])
        if result.picc and result.picc.uid:
            tag = Tag.objects.filter(uid=result.picc.uid_hex).first()
            if tag:
                Tag.objects.filter(pk=tag.pk).update(intentos_sospechosos=F("intentos_sospechosos") + 1)
        scan.tag = tag
        scan.save()
        return scan, tag, result

    uid = result.picc.uid_hex
    counter = result.picc.counter or 0
    scan.contador = counter
    scan.simulado = simulado or uid == SIMULATED_UID.hex().upper()

    # Bloqueo de fila para que dos lecturas simultáneas no acepten el mismo contador
    with transaction.atomic():
        tag, _ = Tag.objects.select_for_update().get_or_create(uid=uid)
        if not tag.activo:
            scan.resultado = Scan.Resultado.INACTIVO
            scan.detalle = con_origen("El chip está dado de baja en el panel")
        elif counter <= tag.ultimo_contador:
            scan.resultado = Scan.Resultado.REPETIDO
            scan.detalle = con_origen(f"Contador {counter} ≤ último aceptado {tag.ultimo_contador}")
            tag.intentos_sospechosos += 1
        else:
            scan.resultado = Scan.Resultado.AUTENTICO
            firma = {"vacio": "Firma CMAC válida (UID + contador)",
                     "url": "Firma CMAC válida (UID + contador + URL)"}.get(result.mac_mode, "Firma CMAC válida")
            scan.detalle = con_origen(firma)
            tag.ultimo_contador = counter
            tag.lecturas_validas += 1
            tag.ultima_lectura = timezone.now()
        tag.save()
        scan.tag = tag
        scan.save()
    return scan, tag, result


CERT_SALT = "tn-cert"
CERT_COOKIE = "tn_cert"

def _uid_enmascarado(uid: str) -> str:
    """Como una tarjeta de crédito: en pares y solo con los 2 últimos visibles. 0478440ABD2390 -> '•• •• •• •• •• 23 90'."""
    pares = [uid[i:i + 2] for i in range(0, len(uid), 2)]
    return " ".join(["••"] * max(len(pares) - 2, 0) + pares[-2:])


def _sin_cache(response):
    """Nada de lo que muestra /v o /c/ debe guardarse en cachés ni filtrarse por Referer."""
    response["Cache-Control"] = "no-store"
    response["Referrer-Policy"] = "no-referrer"
    return response


def _pagina_estado(request, estado):
    """Estados sin datos de la prenda: solo qué ha pasado y qué hacer."""
    return _sin_cache(render(request, "verify/resultado.html", {
        "estado": estado,
        "factory_keys": settings.USING_FACTORY_KEYS,
        "minutos": settings.CERT_MINUTOS,
    }))


def _pagina_certificado(request, scan, tag, token):
    prenda = Prenda.objects.filter(tag=tag).first()
    edicion, edicion_raw = None, (prenda.edicion if prenda else "").strip()
    m = re.fullmatch(r"(\d+)\s*/\s*(\d+)", edicion_raw)
    if m:
        edicion = {"n": m.group(1), "de": m.group(2)}
    nombre = prenda.nombre if prenda else tag.nombre
    vistas = [{"slug": slug, "nombre": etiqueta, "url": reverse("certificado_foto", args=[token, slug]),
               "alt": f"{nombre}, {etiqueta.lower()}"}
              for slug, _, etiqueta in (prenda.vistas() if prenda else [])]
    return _sin_cache(render(request, "verify/resultado.html", {
        "estado": "autentica",
        "prenda": prenda,
        "nombre": nombre or "Prenda TrueNotions",
        # Un nombre con una palabra muy larga se reduce para que no se corte en pantallas estrechas
        "nombre_largo": max((len(w) for w in (nombre or "").split()), default=0) > 9,
        "tipo": (prenda.tipo or prenda.coleccion) if prenda else "",
        "edicion": edicion,
        "edicion_raw": "" if edicion else edicion_raw,
        "vistas": vistas,
        "uid_oculto": _uid_enmascarado(tag.uid),
        "fecha_cert": (prenda.fecha_grabado if prenda and prenda.fecha_grabado else None)
                      or tag.fecha_grabado or scan.fecha,
        "verificacion": tag.lecturas_validas,
        "factory_keys": settings.USING_FACTORY_KEYS,
        "minutos": settings.CERT_MINUTOS,
    }))


def verificar(request, picc_param, mac_param):
    picc_hex = request.GET.get(picc_param, "")
    mac_hex = request.GET.get(mac_param, "")
    scan, tag, result = _verify_and_record(request, picc_hex, mac_hex, mac_param)

    if request.GET.get("format") == "json" or "application/json" in request.META.get("HTTP_ACCEPT", ""):
        return _sin_cache(JsonResponse({
            "resultado": scan.resultado,
            "autentico": scan.resultado == Scan.Resultado.AUTENTICO,
            "uid": tag.uid if tag else None,
            "contador": scan.contador,
            "detalle": scan.detalle,
        }))

    if scan.resultado == Scan.Resultado.AUTENTICO:
        # La URL del chip se gasta aquí: el certificado vive en /c/<token>, ligado a este dispositivo.
        nonce = secrets.token_urlsafe(24)
        token = signing.dumps({"scan": scan.id, "n": nonce}, salt=CERT_SALT)
        response = HttpResponseRedirect(reverse("certificado", args=[token]))
        response.status_code = 303
        response.set_cookie(CERT_COOKIE, nonce, max_age=settings.CERT_MINUTOS * 60, path="/c/",
                            httponly=True, samesite="Lax", secure=settings.HTTPS_ONLY)
        return _sin_cache(response)

    estado = {Scan.Resultado.REPETIDO: "usado", Scan.Resultado.INACTIVO: "baja"}.get(scan.resultado, "falsa")
    return _pagina_estado(request, estado)


def _certificado_valido(request, token):
    """(scan, tag) si el token, la cookie del dispositivo y el chip siguen siendo válidos; si no, None."""
    try:
        data = signing.loads(token, salt=CERT_SALT, max_age=settings.CERT_MINUTOS * 60)
        scan_id, nonce = int(data["scan"]), str(data["n"])
    except (signing.BadSignature, KeyError, TypeError, ValueError):
        return None
    cookie = request.COOKIES.get(CERT_COOKIE, "")
    if not hmac.compare_digest(cookie.encode(), nonce.encode()):
        return None
    scan = Scan.objects.select_related("tag").filter(pk=scan_id, resultado=Scan.Resultado.AUTENTICO).first()
    if not scan or not scan.tag or not scan.tag.activo:
        return None
    return scan, scan.tag


def certificado(request, token):
    """Certificado de un solo uso: token firmado + cookie del mismo dispositivo + caducidad."""
    valido = _certificado_valido(request, token)
    if not valido:
        return _pagina_estado(request, "caducado")
    return _pagina_certificado(request, *valido, token)


def certificado_foto(request, token, vista):
    """Las fotos de la prenda solo se entregan con un certificado vigente (mismas reglas que /c/)."""
    campo = {slug: campo for slug, campo, _ in VISTAS}.get(vista)
    valido = _certificado_valido(request, token) if campo else None
    prenda = Prenda.objects.filter(tag=valido[1]).first() if valido else None
    archivo = getattr(prenda, campo) if prenda else None
    if not archivo:
        raise Http404
    try:
        f = archivo.open("rb")
    except OSError:
        raise Http404
    tipo = mimetypes.guess_type(archivo.name)[0] or "application/octet-stream"
    # Caché solo privada (del navegador) y mientras dura el enlace: la foto no se pide dos veces al recargar
    r = FileResponse(f, content_type=tipo)
    r["Cache-Control"] = f"private, max-age={settings.CERT_MINUTOS * 60}"
    r["Referrer-Policy"] = "no-referrer"
    return r


def favicon(request):
    """El logo de marca (mismo componente que la cabecera) como favicon."""
    r = HttpResponse(emblema.svg(64, animado=False, xmlns=True), content_type="image/svg+xml")
    r["Cache-Control"] = "public, max-age=86400"
    return r


def verificar_corto(request):
    """URL corta para producción: /v?e=...&c=..."""
    return verificar(request, "e", "c")


def verificar_compat(request):
    """Mismo formato que el servidor de pruebas: /tag?picc_data=...&cmac=..."""
    return verificar(request, "picc_data", "cmac")


def inicio(request):
    host = request.get_host()
    plantilla = sdm.tag_template(f"{host}{reverse('verificar')}")
    return render(request, "verify/inicio.html", {
        "plantilla": plantilla,
        "host": host,
        "factory_keys": settings.USING_FACTORY_KEYS,
        "modo": settings.MODO_CLAVES,
        "huella": settings.TN_HUELLA,
        "simulator": settings.SIMULATOR_ENABLED,
        "total_tags": Tag.objects.count(),
        "total_scans": Scan.objects.count(),
    })


def plantilla(request):
    """Calculadora: genera el texto para TagXplorer y los offsets para cualquier dirección."""
    base = request.GET.get("base", "").strip() or f"{request.get_host()}{reverse('verificar')}"
    try:
        data = sdm.tag_template(base)
        error = ""
    except ValueError as exc:
        data, error = None, str(exc)
    return render(request, "verify/plantilla.html", {"base": base, "p": data, "error": error})


def simulador(request):
    """Genera lecturas válidas como si fueran de un chip, para probar sin hardware."""
    if not settings.SIMULATOR_ENABLED:
        return HttpResponseNotFound("Simulador desactivado (solo funciona con las claves de fábrica).")
    tag = Tag.objects.filter(uid=SIMULATED_UID.hex().upper()).first()
    next_ctr = (tag.ultimo_contador if tag else 0) + 1
    picc, mac = sdm.simulate(settings.SDM_META_READ_KEY, settings.SDM_FILE_READ_KEY, SIMULATED_UID, next_ctr)
    link = f"{reverse('verificar')}?e={picc}&c={mac}"
    # Enlace "anterior" para demostrar la detección de copias
    old_link = None
    if next_ctr > 1:
        p2, m2 = sdm.simulate(settings.SDM_META_READ_KEY, settings.SDM_FILE_READ_KEY, SIMULATED_UID, next_ctr - 1)
        old_link = f"{reverse('verificar')}?e={p2}&c={m2}"
    fake = f"{reverse('verificar')}?e={picc}&c={mac[:-1]}{'0' if mac[-1] != '0' else '1'}"
    return render(request, "verify/simulador.html", {
        "link": link, "old_link": old_link, "fake": fake, "counter": next_ctr,
        "uid": SIMULATED_UID.hex().upper(),
    })


def salud(request):
    return JsonResponse({"ok": True})


def api_estado(request):
    """El grabador lo usa para confirmar que el servidor tiene la misma clave."""
    return JsonResponse({"ok": True, "claves": settings.MODO_CLAVES, "huella": settings.TN_HUELLA})


def _api_autorizada(request) -> bool:
    token = settings.TN_API_TOKEN
    auth = request.META.get("HTTP_AUTHORIZATION", "")
    return bool(token) and auth.startswith("Bearer ") and hmac.compare_digest(auth[7:].encode(), token.encode())


def _no_autorizado():
    return JsonResponse({"ok": False, "error": "no autorizado"}, status=403)


def _leer_json(request):
    try:
        return json.loads(request.body)
    except ValueError:
        return None


def _uid_valido(uid) -> str | None:
    uid = str(uid or "").upper()
    return uid if re.fullmatch(r"[0-9A-F]{14}", uid) else None


@csrf_exempt
@require_POST
def api_registrar(request):
    """Grabado sin pedido: registra un chip con un nombre libre."""
    if not _api_autorizada(request):
        return _no_autorizado()
    data = _leer_json(request) or {}
    uid = _uid_valido(data.get("uid"))
    if not uid:
        return JsonResponse({"ok": False, "error": "UID incorrecto"}, status=400)
    tag, creado = Tag.objects.get_or_create(uid=uid)
    tag.registrado, tag.activo = True, True
    tag.fecha_grabado = timezone.now()
    tag.ultimo_contador = 0  # al grabar, el chip reinicia su contador de lecturas
    nombre = str(data.get("nombre", ""))[:200]
    if nombre:
        tag.nombre = nombre
    tag.save()
    return JsonResponse({"ok": True, "nuevo": creado})


def api_pendientes(request):
    """Lista de prendas creadas en la web que faltan por grabar (para el grabador)."""
    if not _api_autorizada(request):
        return _no_autorizado()
    prendas = Prenda.objects.filter(estado=Prenda.Estado.PENDIENTE).order_by("id")[:500]
    return JsonResponse({"ok": True, "prendas": [p.a_dict() for p in prendas]})


@csrf_exempt
@require_POST
def api_vincular(request):
    """El grabador acaba de grabar un chip para una prenda: se enlazan UID y prenda."""
    if not _api_autorizada(request):
        return _no_autorizado()
    data = _leer_json(request) or {}
    uid = _uid_valido(data.get("uid"))
    if not uid:
        return JsonResponse({"ok": False, "error": "UID incorrecto"}, status=400)
    with transaction.atomic():
        prenda = Prenda.objects.select_for_update().filter(codigo=str(data.get("codigo", ""))).first()
        if not prenda:
            return JsonResponse({"ok": False, "error": "la prenda no existe"}, status=404)
        tag, _ = Tag.objects.select_for_update().get_or_create(uid=uid)
        if prenda.estado == Prenda.Estado.GRABADA:
            if prenda.tag_id == tag.id:
                return JsonResponse({"ok": True, "repetido": True})
            return JsonResponse({"ok": False, "error": f"{prenda.codigo} ya está grabada en otro chip"}, status=409)
        if prenda.estado == Prenda.Estado.ANULADA:
            return JsonResponse({"ok": False, "error": f"{prenda.codigo} está anulada"}, status=409)
        otra = Prenda.objects.filter(tag=tag).exclude(pk=prenda.pk).first()
        if otra:
            return JsonResponse({"ok": False, "error": f"este chip ya es de {otra.codigo}; restáuralo primero"},
                                status=409)
        ahora = timezone.now()
        prenda.tag, prenda.estado, prenda.fecha_grabado = tag, Prenda.Estado.GRABADA, ahora
        prenda.save()
        tag.registrado, tag.fecha_grabado, tag.nombre, tag.activo = True, ahora, prenda.nombre[:200], True
        tag.ultimo_contador = 0  # al grabar, el chip reinicia su contador de lecturas
        tag.save()
    return JsonResponse({"ok": True, "prenda": prenda.a_dict()})


@csrf_exempt
@require_POST
def api_liberar(request):
    """El grabador restauró un chip: la prenda vuelve a pendiente y el chip queda inactivo."""
    if not _api_autorizada(request):
        return _no_autorizado()
    uid = _uid_valido((_leer_json(request) or {}).get("uid"))
    if not uid:
        return JsonResponse({"ok": False, "error": "UID incorrecto"}, status=400)
    tag = Tag.objects.filter(uid=uid).first()
    liberada = None
    if tag:
        prenda = Prenda.objects.filter(tag=tag).first()
        if prenda:
            prenda.tag, prenda.estado, prenda.fecha_grabado = None, Prenda.Estado.PENDIENTE, None
            prenda.save()
            liberada = prenda.codigo
        tag.registrado, tag.activo = False, False
        tag.ultimo_contador = 0
        tag.save()
    return JsonResponse({"ok": True, "prenda_liberada": liberada})


@staff_member_required(login_url="/panel/login/")
def prendas(request):
    """Página para crear prendas (una o una tanda numerada) y ver su estado."""
    form = TandaForm(request.POST or None, request.FILES or None)
    if request.method == "POST" and form.is_valid():
        d = form.cleaned_data
        n = d["cantidad"]
        rutas = {}   # campo -> ruta ya guardada: cada archivo se guarda una sola vez para toda la tanda
        with transaction.atomic():
            for i in range(1, n + 1):
                prenda = Prenda(
                    nombre=d["nombre"], tipo=d["tipo"], coleccion=d["coleccion"], talla=d["talla"],
                    color=d["color"], descripcion=d["descripcion"], edicion=f"{i}/{n}" if n > 1 else d["edicion"])
                for campo in CAMPOS_FOTO:
                    archivo = d.get(campo)
                    if archivo and campo not in rutas:
                        getattr(prenda, campo).save(archivo.name, archivo, save=False)
                        rutas[campo] = getattr(prenda, campo).name
                    elif campo in rutas:
                        setattr(prenda, campo, rutas[campo])
                prenda.save()
        messages.success(request, f"{n} prenda(s) creada(s). Ya aparecen en el grabador.")
        return redirect("prendas")
    lista = Prenda.objects.select_related("tag").order_by("-id")[:200]
    foto_form = FotoForm()
    cuenta = {e: Prenda.objects.filter(estado=e).count() for e in Prenda.Estado.values}
    return render(request, "verify/prendas.html", {
        "form": form, "lista": lista, "cuenta": cuenta, "foto_form": foto_form,
        "plantilla": sdm.tag_template(f"{request.get_host()}{reverse('verificar')}"),
        "modo": settings.MODO_CLAVES,
    })


@staff_member_required(login_url="/panel/login/")
@require_POST
def prenda_foto(request, pk):
    """Añade o cambia la foto de una prenda (y, si se pide, la de todas las de su mismo nombre y colección)."""
    prenda = get_object_or_404(Prenda, pk=pk)
    form = FotoForm(request.POST, request.FILES)
    if form.is_valid():
        subidas = {c: form.cleaned_data[c] for c in CAMPOS_FOTO if form.cleaned_data.get(c)}
        for campo, archivo in subidas.items():
            getattr(prenda, campo).save(archivo.name, archivo, save=False)
        prenda.save()
        otras = 0
        if form.cleaned_data["todas"]:
            mismas = Prenda.objects.filter(nombre=prenda.nombre, coleccion=prenda.coleccion).exclude(pk=prenda.pk)
            otras = mismas.update(**{c: getattr(prenda, c).name for c in subidas})
        messages.success(request, f"{len(subidas)} foto(s) guardada(s) en {prenda.codigo}"
                                  + (f" y en {otras} prenda(s) más." if otras else "."))
    else:
        messages.error(request, "No se pudieron guardar las fotos: " + " ".join(e for es in form.errors.values() for e in es))
    return redirect("prendas")
