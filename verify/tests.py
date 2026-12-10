import json
import os
import time
from unittest import mock

from django.conf import settings
from django.test import TestCase, override_settings

from . import sdm
from .models import Scan, Tag

ZERO = bytes(16)
# Ejemplo oficial de NXP AN12196 (claves de fábrica): UID 04DE5F1EACC040, contador 61
NXP_PICC = "EF963FF7828658A599F3041510671E88"
NXP_MAC = "94EED9EE65337086"


class CryptoTests(TestCase):
    def test_nxp_vector(self):
        r = sdm.verify(NXP_PICC, NXP_MAC, ZERO, ZERO)
        self.assertTrue(r.valid)
        self.assertEqual(r.picc.uid_hex, "04DE5F1EACC040")
        self.assertEqual(r.picc.counter, 61)

    def test_wrong_key(self):
        r = sdm.verify(NXP_PICC, NXP_MAC, ZERO, bytes.fromhex("11" * 16))
        self.assertFalse(r.valid)

    def test_template_matches_tagxplorer(self):
        t = sdm.tag_template("sdm.nfcdeveloper.com/tag", "picc_data", "cmac")
        self.assertEqual((t["length"], t["picc_offset"], t["mac_offset"]), (89, 42, 80))

    def test_custom_keys_roundtrip(self):
        meta, file_ = bytes.fromhex("A1" * 16), bytes.fromhex("B2" * 16)
        uid = bytes.fromhex("04010203040506")
        p, m = sdm.simulate(meta, file_, uid, 9)
        r = sdm.verify(p, m, meta, file_)
        self.assertTrue(r.valid)
        self.assertEqual(r.picc.counter, 9)
        self.assertFalse(sdm.verify(p, m, ZERO, ZERO).valid)


class FlowTests(TestCase):
    def get(self, picc, mac, path="/v", p="e", c="c", client=None):
        # follow=True: las lecturas auténticas redirigen (303) a /c/<token> y el cliente guarda la cookie
        return (client or self.client).get(f"{path}?{p}={picc}&{c}={mac}", follow=True)

    def test_authentic_then_replay(self):
        r = self.get(NXP_PICC, NXP_MAC)
        self.assertContains(r, "Prenda auténtica")
        r = self.get(NXP_PICC, NXP_MAC)
        self.assertContains(r, "Enlace ya utilizado")
        self.assertNotContains(r, "04DE5F1EACC040")
        self.assertNotContains(r, "04 DE 5F")
        tag = Tag.objects.get(uid="04DE5F1EACC040")
        self.assertEqual((tag.lecturas_validas, tag.intentos_sospechosos, tag.ultimo_contador), (1, 1, 61))

    def test_compat_route(self):
        r = self.get(NXP_PICC, NXP_MAC, path="/tag", p="picc_data", c="cmac")
        self.assertContains(r, "Prenda auténtica")

    def test_forged_and_malformed(self):
        self.assertContains(self.get(NXP_PICC, "0000000000000000"), "No se pudo verificar")
        self.assertContains(self.get("XYZ", "123"), "No se pudo verificar")
        self.assertEqual(Scan.objects.filter(resultado=Scan.Resultado.ERROR).count(), 1)

    def test_deactivated_chip(self):
        Tag.objects.create(uid="04DE5F1EACC040", activo=False)
        self.assertContains(self.get(NXP_PICC, NXP_MAC), "dado de baja")

    def test_json(self):
        r = self.client.get(f"/v?e={NXP_PICC}&c={NXP_MAC}&format=json")
        self.assertEqual(r.status_code, 200)
        j = r.json()
        self.assertEqual(set(j), {"resultado", "autentico", "uid", "contador", "detalle"})
        self.assertEqual((j["resultado"], j["autentico"], j["uid"], j["contador"]),
                         ("autentico", True, "04DE5F1EACC040", 61))
        self.assertNotIn("tn_cert", r.cookies)
        r = self.client.get(f"/v?e={NXP_PICC}&c={NXP_MAC}&format=json")
        self.assertEqual((r.json()["resultado"], r.json()["autentico"]), ("repetido", False))

    def detalle_json(self, **cabeceras):
        r = self.client.get(f"/v?e={NXP_PICC}&c={NXP_MAC}&format=json", **cabeceras)
        return r.json()["detalle"], Scan.objects.latest("id").ip

    def test_detalle_modo_vacio_y_origen_de_la_ip(self):
        detalle, ip = self.detalle_json()
        self.assertEqual(detalle, "Firma CMAC válida (UID + contador) · IP vía REMOTE_ADDR")
        self.assertEqual(ip, "127.0.0.1")

    def test_detalle_modo_url(self):
        uid = bytes.fromhex("04112233445566")
        p, _ = sdm.simulate(ZERO, ZERO, uid, 3)
        picc = sdm.decrypt_picc_data(ZERO, bytes.fromhex(p))
        mac = sdm.compute_sdm_mac(ZERO, picc, f"testserver/v?e={p}&c=".encode()).hex().upper()
        self.client.get(f"/v?e={p}&c={mac}")
        self.assertEqual(Scan.objects.latest("id").detalle, "Firma CMAC válida (UID + contador + URL) · IP vía REMOTE_ADDR")

    def test_prioridad_de_cabeceras_de_ip(self):
        todas = {"HTTP_X_FORWARDED_FOR": "1.1.1.1, 9.9.9.9", "HTTP_X_REAL_IP": "2.2.2.2",
                 "HTTP_CF_CONNECTING_IP": "3.3.3.3"}
        self.assertEqual(self.detalle_json(**todas)[1], "3.3.3.3")
        Tag.objects.update(ultimo_contador=0)
        d, ip = self.detalle_json(HTTP_X_FORWARDED_FOR="1.1.1.1", HTTP_X_REAL_IP="2.2.2.2")
        self.assertEqual((ip, d.endswith("IP vía X-Real-IP")), ("2.2.2.2", True))
        Tag.objects.update(ultimo_contador=0)
        d, ip = self.detalle_json(HTTP_X_FORWARDED_FOR="1.1.1.1, 9.9.9.9")
        self.assertEqual((ip, d.endswith("IP vía X-Forwarded-For")), ("1.1.1.1", True))
        # Una cabecera con basura no sirve como IP: se pasa a la siguiente
        Tag.objects.update(ultimo_contador=0)
        d, ip = self.detalle_json(HTTP_X_REAL_IP="no-es-una-ip", HTTP_X_FORWARDED_FOR="1.1.1.1")
        self.assertEqual((ip, d.endswith("IP vía X-Forwarded-For")), ("1.1.1.1", True))

    def test_origen_de_ip_tambien_en_lecturas_no_autenticas(self):
        self.client.get(f"/v?e={NXP_PICC}&c=0000000000000000", HTTP_X_REAL_IP="2.2.2.2")
        s = Scan.objects.latest("id")
        self.assertEqual((s.ip, s.resultado), ("2.2.2.2", "falso"))
        self.assertTrue(s.detalle.endswith("IP vía X-Real-IP"))

    def test_autentica_redirige_con_cookie_y_cabeceras(self):
        r = self.client.get(f"/v?e={NXP_PICC}&c={NXP_MAC}")
        self.assertEqual(r.status_code, 303)
        self.assertRegex(r["Location"], r"^/c/[\w.:-]+$")
        ck = r.cookies["tn_cert"]
        self.assertTrue(ck["httponly"])
        self.assertEqual((ck["samesite"], ck["path"], ck["max-age"]), ("Lax", "/c/", settings.CERT_MINUTOS * 60))
        self.assertEqual(bool(ck["secure"]), settings.HTTPS_ONLY)
        for resp in (r, self.client.get(r["Location"]), self.client.get(f"/v?e={NXP_PICC}&c={NXP_MAC}")):
            self.assertEqual(resp["Cache-Control"], "no-store")
            self.assertEqual(resp["Referrer-Policy"], "no-referrer")
        self.assertContains(self.client.get(r["Location"]), 'name="robots" content="noindex"')

    def test_certificado_mismo_cliente(self):
        r = self.get(NXP_PICC, NXP_MAC)
        self.assertEqual(r.redirect_chain[0][1], 303)
        self.assertContains(r, "Prenda auténtica")
        self.assertContains(r, "ID del chip")
        self.assertContains(r, "•• •• •• •• •• C0 40")
        self.assertNotContains(r, "04 DE 5F")
        self.assertContains(r, "Verificada por chip", count=1)
        self.assertContains(r, "Enlace de un solo uso, válido por 10 minutos en este móvil")
        # Recargar /c/ en el mismo dispositivo sigue funcionando mientras no caduque
        self.assertContains(self.client.get(r.redirect_chain[0][0]), "Prenda auténtica")

    def test_certificado_otro_cliente_caducado(self):
        r = self.get(NXP_PICC, NXP_MAC)
        url = r.redirect_chain[0][0]
        from django.test import Client
        otro = Client()
        r2 = otro.get(url)
        self.assertContains(r2, "Enlace caducado")
        self.assertNotContains(r2, "04DE5F1EACC040")
        self.assertNotContains(r2, "04 DE 5F")
        self.assertNotContains(r2, "Prenda auténtica")
        # Cookie con otro valor tampoco vale
        otro.cookies["tn_cert"] = "x" * 32
        self.assertContains(otro.get(url), "Enlace caducado")

    def test_certificado_pasado_el_tiempo_caducado(self):
        r = self.get(NXP_PICC, NXP_MAC)
        url = r.redirect_chain[0][0]
        futuro = time.time() + settings.CERT_MINUTOS * 60 + 5
        with mock.patch("django.core.signing.time.time", return_value=futuro):
            self.assertContains(self.client.get(url), "Enlace caducado")

    def test_token_manipulado(self):
        self.assertContains(self.client.get("/c/basura"), "Enlace caducado")
        r = self.get(NXP_PICC, NXP_MAC)
        self.assertContains(self.client.get(r.redirect_chain[0][0][:-2] + "xx"), "Enlace caducado")

    def test_chip_dado_de_baja_despues_del_escaneo(self):
        r = self.get(NXP_PICC, NXP_MAC)
        Tag.objects.filter(uid="04DE5F1EACC040").update(activo=False)
        self.assertContains(self.client.get(r.redirect_chain[0][0]), "Enlace caducado")

    def test_estados_sin_datos(self):
        Tag.objects.create(uid="04DE5F1EACC040", activo=False, nombre="Camiseta Secreta")
        r = self.get(NXP_PICC, NXP_MAC)
        self.assertContains(r, "dado de baja")
        self.assertContains(r, "Acerca tu móvil a la etiqueta")
        for texto in ("04DE5F1EACC040", "Camiseta Secreta", "04 DE 5F", "•• ••", "ID del chip"):
            self.assertNotContains(r, texto)
        r = self.get(NXP_PICC, "0000000000000000")
        self.assertContains(r, "No se pudo verificar")
        self.assertNotContains(r, "04DE5F1EACC040")

    def test_mac_input_offset_7(self):
        """Chip configurado con 'MAC input offset = 7': la firma cubre la URL."""
        uid = bytes.fromhex("04112233445566")
        p, _ = sdm.simulate(ZERO, ZERO, uid, 3)
        picc = sdm.decrypt_picc_data(ZERO, bytes.fromhex(p))
        mac = sdm.compute_sdm_mac(ZERO, picc, f"testserver/v?e={p}&c=".encode()).hex().upper()
        self.assertContains(self.get(p, mac), "Prenda auténtica")

    def test_simulator_flow(self):
        r = self.client.get("/simulador")
        self.assertEqual(r.status_code, 200)
        self.assertContains(self.client.get(r.context["link"], follow=True), "Prenda auténtica")
        r = self.client.get("/simulador")
        self.client.get(r.context["link"], follow=True)
        self.assertContains(self.client.get(r.context["old_link"]), "Enlace ya utilizado")
        self.assertContains(self.client.get(r.context["fake"]), "No se pudo verificar")
        self.assertTrue(Scan.objects.filter(simulado=True).exists())

    @override_settings(SIMULATOR_ENABLED=False)
    def test_simulator_off(self):
        self.assertEqual(self.client.get("/simulador").status_code, 404)

    def test_pages(self):
        self.assertContains(self.client.get("/"), "testserver/v?e=")
        self.assertContains(self.client.get("/plantilla?base=truenotions.com/v"), "truenotions.com/v?e=")
        self.assertEqual(self.client.get("/salud").json(), {"ok": True})



from .claves import ClavesMaestras  # noqa: E402

MAESTRA = ClavesMaestras(bytes(range(32)))
VER = MAESTRA.verificacion()
CLAVES_PROPIAS = dict(
    SDM_META_READ_KEY=VER.clave_meta(), SDM_FILE_READ_KEY=VER.clave_archivo,
    USING_FACTORY_KEYS=False, SIMULATOR_ENABLED=False, MODO_CLAVES="propias",
    TN_HUELLA="ABC123", TN_API_TOKEN=VER.token_api(),
)


@override_settings(**CLAVES_PROPIAS)
class ClavesPropiasTests(TestCase):
    def lectura(self, uid, ctr):
        uid_b = bytes.fromhex(uid)
        keys = MAESTRA.claves_chip(uid_b)
        return sdm.simulate(keys[1], keys[2], uid_b, ctr)

    def test_clave_por_chip(self):
        e, c = self.lectura("04112233445566", 5)
        r = self.client.get(f"/v?e={e}&c={c}", follow=True)
        self.assertContains(r, "Prenda auténtica")
        self.assertNotContains(r, "Modo de pruebas")
        # La firma de un chip no vale con la clave de otro: cambiamos solo el UID cifrado
        otra = MAESTRA.claves_chip(bytes.fromhex("04112233445599"))
        e2, _ = sdm.simulate(otra[1], otra[2], bytes.fromhex("04112233445599"), 6)
        self.assertContains(self.client.get(f"/v?e={e2}&c={c}"), "No se pudo verificar")
        # Las claves de fábrica ya no sirven
        self.assertContains(self.client.get(f"/v?e={NXP_PICC}&c={NXP_MAC}"), "No se pudo verificar")

    def test_simulador_apagado(self):
        self.assertEqual(self.client.get("/simulador").status_code, 404)

    def test_estado_y_registro(self):
        self.assertEqual(self.client.get("/api/estado").json()["huella"], "ABC123")
        url = "/api/registrar"
        body = '{"uid": "04112233445566", "nombre": "Camiseta Ruta M"}'
        self.assertEqual(self.client.post(url, body, content_type="application/json").status_code, 403)
        self.assertEqual(self.client.post(url, body, content_type="application/json",
                                          HTTP_AUTHORIZATION="Bearer malo").status_code, 403)
        r = self.client.post(url, body, content_type="application/json",
                             HTTP_AUTHORIZATION=f"Bearer {VER.token_api()}")
        self.assertTrue(r.json()["ok"])
        r = self.client.post(url, '{"uid": "zz"}', content_type="application/json",
                             HTTP_AUTHORIZATION=f"Bearer {VER.token_api()}")
        self.assertEqual(r.status_code, 400)
        e, c = self.lectura("04112233445566", 1)
        r = self.client.get(f"/v?e={e}&c={c}", follow=True)
        self.assertContains(r, "Camiseta Ruta M")
        self.assertContains(r, "Certificado")


class RegistroSinClavesTests(TestCase):
    def test_api_desactivada_en_modo_pruebas(self):
        r = self.client.post("/api/registrar", "{}", content_type="application/json",
                             HTTP_AUTHORIZATION="Bearer x")
        self.assertEqual(r.status_code, 403)


from django.contrib.auth import get_user_model  # noqa: E402

from .models import Prenda  # noqa: E402


@override_settings(**CLAVES_PROPIAS, HTTPS_ONLY=False, SESSION_COOKIE_SECURE=False, CSRF_COOKIE_SECURE=False)
class PrendasTests(TestCase):
    AUTH = {"HTTP_AUTHORIZATION": f"Bearer {VER.token_api()}"}

    def post(self, url, data, **extra):
        return self.client.post(url, json.dumps(data), content_type="application/json", **extra)

    def test_flujo_web_a_chip(self):
        # La página exige iniciar sesión de administrador
        self.assertEqual(self.client.get("/prendas").status_code, 302)
        get_user_model().objects.create_superuser("admin", "", "Clave-Larga-123")
        self.client.login(username="admin", password="Clave-Larga-123")
        r = self.client.post("/prendas", {"nombre": "Camiseta Ruta", "coleccion": "Invierno 26",
                                          "talla": "M", "color": "Negro", "cantidad": 3})
        self.assertEqual(r.status_code, 302)
        self.assertEqual([p.edicion for p in Prenda.objects.all()], ["1/3", "2/3", "3/3"])
        self.assertContains(self.client.get("/prendas"), "Pendiente de grabar")
        self.client.logout()

        # El grabador ve las pendientes (y nadie más)
        self.assertEqual(self.client.get("/api/pendientes").status_code, 403)
        pend = self.client.get("/api/pendientes", **self.AUTH).json()["prendas"]
        self.assertEqual([p["codigo"] for p in pend], ["TN-000001", "TN-000002", "TN-000003"])

        # Graba la 1 en un chip y la vincula
        r = self.post("/api/vincular", {"codigo": "TN-000001", "uid": "04112233445566"}, **self.AUTH)
        self.assertTrue(r.json()["ok"])
        self.assertEqual(len(self.client.get("/api/pendientes", **self.AUTH).json()["prendas"]), 2)
        # Repetir el mismo vínculo no falla; otro chip para la misma prenda sí; el mismo chip para otra prenda también
        self.assertTrue(self.post("/api/vincular", {"codigo": "TN-000001", "uid": "04112233445566"}, **self.AUTH).json()["ok"])
        self.assertEqual(self.post("/api/vincular", {"codigo": "TN-000001", "uid": "04AAAAAAAAAAAA"}, **self.AUTH).status_code, 409)
        self.assertEqual(self.post("/api/vincular", {"codigo": "TN-000002", "uid": "04112233445566"}, **self.AUTH).status_code, 409)
        self.assertEqual(self.post("/api/vincular", {"codigo": "TN-000002", "uid": "x"}, **self.AUTH).status_code, 400)
        self.assertEqual(self.post("/api/vincular", {"codigo": "TN-999999", "uid": "04AAAAAAAAAAAA"}, **self.AUTH).status_code, 404)
        self.assertEqual(self.post("/api/vincular", {"codigo": "TN-000002", "uid": "04AAAAAAAAAAAA"}).status_code, 403)

        # El móvil lee el chip -> ve los datos de la prenda
        keys = MAESTRA.claves_chip(bytes.fromhex("04112233445566"))
        e, c = sdm.simulate(keys[1], keys[2], bytes.fromhex("04112233445566"), 1)
        r = self.client.get(f"/v?e={e}&c={c}", follow=True)
        for texto in ("Prenda auténtica", "Camiseta Ruta", "Invierno 26", "de 3", "TN-000001", "•• •• •• •• •• 55 66"):
            self.assertContains(r, texto)
        self.assertNotContains(r, "04 11 22")
        self.assertNotContains(r, "04112233445566")
        # Reabrir la misma URL /v (copiada) no muestra nada de la prenda
        r = self.client.get(f"/v?e={e}&c={c}")
        self.assertContains(r, "Enlace ya utilizado")
        for texto in ("Camiseta Ruta", "TN-000001", "Invierno 26", "04112233445566", "•• ••", "ID del chip"):
            self.assertNotContains(r, texto)

        # Restaurar el chip -> la prenda vuelve a pendiente y el chip deja de certificar
        r = self.post("/api/liberar", {"uid": "04112233445566"}, **self.AUTH)
        self.assertEqual(r.json()["prenda_liberada"], "TN-000001")
        self.assertEqual(Prenda.objects.get(codigo="TN-000001").estado, "pendiente")
        e, c = sdm.simulate(keys[1], keys[2], bytes.fromhex("04112233445566"), 2)
        self.assertContains(self.client.get(f"/v?e={e}&c={c}"), "dado de baja")
        # Se puede volver a vincular (regrabado)
        self.assertTrue(self.post("/api/vincular", {"codigo": "TN-000002", "uid": "04112233445566"}, **self.AUTH).json()["ok"])
        e, c = sdm.simulate(keys[1], keys[2], bytes.fromhex("04112233445566"), 3)
        self.assertContains(self.client.get(f"/v?e={e}&c={c}", follow=True), "Edición limitada · 2 de 3")


@override_settings(**CLAVES_PROPIAS)
class ChipReutilizadoTests(TestCase):
    """El NTAG 424 real reinicia su contador al regrabarse: el servidor debe aceptarlo."""
    AUTH = {"HTTP_AUTHORIZATION": f"Bearer {VER.token_api()}"}

    def leer(self, ctr):
        uid = bytes.fromhex("0474440ABD2390")
        k = MAESTRA.claves_chip(uid)
        e, c = sdm.simulate(k[1], k[2], uid, ctr)
        return self.client.get(f"/v?e={e}&c={c}", follow=True)

    def test_regrabado_con_contador_reiniciado(self):
        self.client.post("/api/registrar", json.dumps({"uid": "0474440ABD2390"}),
                         content_type="application/json", **self.AUTH)
        for n in range(1, 6):
            self.assertContains(self.leer(n), "Prenda auténtica")
        self.client.post("/api/liberar", json.dumps({"uid": "0474440ABD2390"}),
                         content_type="application/json", **self.AUTH)
        Prenda.objects.create(nombre="Demo")
        r = self.client.post("/api/vincular", json.dumps({"codigo": "TN-000001", "uid": "0474440ABD2390"}),
                             content_type="application/json", **self.AUTH)
        self.assertTrue(r.json()["ok"])
        self.assertContains(self.leer(1), "Prenda auténtica")   # contador reiniciado en el chip
        self.assertContains(self.leer(1), "Enlace ya utilizado")  # la copia se sigue detectando
        self.assertContains(self.leer(2), "Prenda auténtica")


import shutil  # noqa: E402
import tempfile  # noqa: E402

from django.core.files.uploadedfile import SimpleUploadedFile  # noqa: E402

PNG = (b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15\xc4\x89"
       b"\x00\x00\x00\rIDATx\x9cc\xf8\xff\xff?\x00\x05\xfe\x02\xfe\xa7\x9a\xa0\xa0\x00\x00\x00\x00IEND\xaeB`\x82")


class DisenoCertificadoTests(TestCase):
    """Datos reales en la página, foto protegida por el mismo enlace de un solo uso, favicon."""

    def setUp(self):
        self.media = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.media, True)
        self.ov = override_settings(MEDIA_ROOT=self.media)
        self.ov.enable()
        self.addCleanup(self.ov.disable)
        tag = Tag.objects.create(uid="04DE5F1EACC040", registrado=True)
        self.prenda = Prenda.objects.create(
            nombre="Camiseta Ruta", tipo="Camiseta premium", coleccion="Invierno 26", talla="L", color="Negro",
            edicion="2/50", estado="grabada", tag=tag, foto=SimpleUploadedFile("f.png", PNG, "image/png"))

    def abrir(self):
        return self.client.get(f"/v?e={NXP_PICC}&c={NXP_MAC}", follow=True)

    def test_datos_reales_en_la_pagina(self):
        r = self.abrir()
        for t in ("Edición limitada · 2 de 50", "Camiseta Ruta",
                  "Camiseta premium", "Prenda auténtica", "Verificada por chip", "ID del chip", "•• •• •• •• •• C0 40",
                  "TN-000001", "Verificación n.º", "Talla", "Color", "Negro", 'alt="Camiseta Ruta, frente"',
                  "Inter+Tight", 'rel="icon"'):
            self.assertContains(r, t)
        self.assertNotContains(r, "Invierno 26")  # el tipo manda sobre la colección

    def test_sin_tipo_ni_foto(self):
        Prenda.objects.filter(pk=self.prenda.pk).update(tipo="", foto="")
        r = self.abrir()
        self.assertContains(r, "Invierno 26")
        self.assertNotContains(r, "<img")
        self.assertContains(r, "sin-foto")
        self.assertEqual(r.context["vistas"], [])

    def test_foto_solo_con_certificado_vigente(self):
        r = self.abrir()
        url = r.context["vistas"][0]["url"]
        f = self.client.get(url)
        self.assertEqual((f.status_code, f["Content-Type"], f["Cache-Control"]),
                         (200, "image/png", "private, max-age=600"))
        self.assertEqual(b"".join(f.streaming_content), PNG)
        from django.test import Client
        self.assertEqual(Client().get(url).status_code, 404)          # otro dispositivo
        self.assertEqual(self.client.get("/c/mal/foto/frente").status_code, 404)
        self.assertEqual(self.client.get(url.rsplit("/", 1)[0] + "/inventada").status_code, 404)

    def test_cuatro_vistas_con_selector(self):
        Prenda.objects.filter(pk=self.prenda.pk).update(foto_espalda="fotos/e.png", foto_manga_d="fotos/d.png",
                                                        foto_manga_i="fotos/i.png")
        os.makedirs(f"{self.media}/fotos", exist_ok=True)
        for n in ("e", "d", "i"):
            with open(f"{self.media}/fotos/{n}.png", "wb") as fh:
                fh.write(PNG)
        r = self.abrir()
        self.assertEqual([v["slug"] for v in r.context["vistas"]], ["frente", "espalda", "manga-d", "manga-i"])
        for t in ("Frente", "Espalda", "Manga derecha", "Manga izquierda", 'role="group"',
                  'alt="Camiseta Ruta, manga izquierda"', 'aria-pressed="true"'):
            self.assertContains(r, t)
        # solo la primera se pide de entrada; las demás esperan a data-src
        self.assertEqual(r.content.decode().count('data-src="'), 3)
        for v in r.context["vistas"]:
            self.assertEqual(self.client.get(v["url"]).status_code, 200)

    def test_una_sola_vista_sin_selector(self):
        r = self.abrir()
        self.assertEqual(len(r.context["vistas"]), 1)
        self.assertNotContains(r, 'class="vistas"')

    def test_favicon(self):
        r = self.client.get("/favicon.svg")
        self.assertEqual(r["Content-Type"], "image/svg+xml")
        self.assertIn(b'xmlns="http://www.w3.org/2000/svg"', r.content)


@override_settings(HTTPS_ONLY=False, SESSION_COOKIE_SECURE=False, CSRF_COOKIE_SECURE=False)
class SubidaFotoTests(TestCase):
    def setUp(self):
        self.media = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.media, True)
        ov = override_settings(MEDIA_ROOT=self.media)
        ov.enable()
        self.addCleanup(ov.disable)
        get_user_model().objects.create_superuser("admin", "", "Clave-Larga-123")
        self.client.login(username="admin", password="Clave-Larga-123")

    def png(self, nombre="f.png", lado=2400):
        from io import BytesIO
        from PIL import Image
        buf = BytesIO()
        Image.new("RGBA", (lado, int(lado * 1.2)), (20, 20, 20, 0)).save(buf, "PNG")
        return SimpleUploadedFile(nombre, buf.getvalue(), "image/png")

    def test_tanda_con_foto_compartida(self):
        r = self.client.post("/prendas", {"nombre": "Camiseta Ruta", "tipo": "Camiseta premium", "cantidad": 3,
                                          "foto": self.png()})
        self.assertEqual(r.status_code, 302)
        ps = list(Prenda.objects.all())
        self.assertEqual(len(ps), 3)
        self.assertTrue(all(p.foto and p.tipo == "Camiseta premium" for p in ps))
        self.assertEqual(len({p.foto.name for p in ps}), 1)          # un solo archivo en disco
        from PIL import Image
        with Image.open(ps[0].foto.path) as im:                       # reducida y convertida a WebP
            self.assertEqual((im.format, max(im.size) <= 1100, im.width <= 900), ("WEBP", True, True))
        self.assertTrue(ps[0].foto.name.endswith(".webp"))

    def test_subir_las_cuatro_vistas_y_actualizar_solo_una(self):
        r = self.client.post("/prendas", {"nombre": "Camiseta Ruta", "cantidad": 2, "foto": self.png("a.png"),
                                          "foto_espalda": self.png("b.png"), "foto_manga_d": self.png("c.png"),
                                          "foto_manga_i": self.png("d.png")})
        self.assertEqual(r.status_code, 302)
        a, b = Prenda.objects.all()
        self.assertEqual(len(a.vistas()), 4)
        self.assertEqual((a.foto_espalda.name, a.foto_manga_i.name), (b.foto_espalda.name, b.foto_manga_i.name))
        antes = a.foto.name
        self.client.post(f"/prendas/{a.pk}/foto", {"foto_espalda": self.png("nueva.png"), "todas": "on"})
        a.refresh_from_db(); b.refresh_from_db()
        self.assertEqual((a.foto.name, a.foto_espalda.name), (antes, b.foto_espalda.name))
        self.assertIn("nueva", a.foto_espalda.name)
        r = self.client.post(f"/prendas/{a.pk}/foto", {}, follow=True)
        self.assertContains(r, "Elige al menos una foto")

    def test_rechaza_archivos_que_no_son_imagen(self):
        falso = SimpleUploadedFile("x.png", b"<script>alert(1)</script>", "image/png")
        r = self.client.post("/prendas", {"nombre": "A", "cantidad": 1, "foto": falso})
        self.assertEqual(r.status_code, 200)
        self.assertContains(r, "no es un PNG o WebP válido")
        self.assertEqual(Prenda.objects.count(), 0)
        svg = SimpleUploadedFile("x.svg", PNG, "image/svg+xml")
        self.assertEqual(self.client.post("/prendas", {"nombre": "A", "cantidad": 1, "foto": svg}).status_code, 200)
        self.assertEqual(Prenda.objects.count(), 0)

    def test_foto_en_prenda_existente_y_en_todas(self):
        for _ in range(3):
            Prenda.objects.create(nombre="Camiseta Ruta", coleccion="I26")
        Prenda.objects.create(nombre="Otra")
        a, _, _, otra = Prenda.objects.all()
        r = self.client.post(f"/prendas/{a.pk}/foto", {"foto": self.png(), "todas": "on"})
        self.assertEqual(r.status_code, 302)
        self.assertEqual(Prenda.objects.exclude(foto="").count(), 3)
        self.assertEqual(Prenda.objects.get(pk=otra.pk).foto.name, "")
        self.assertContains(self.client.get("/prendas"), "Fotos: 1 de 4")
        r = self.client.post(f"/prendas/{otra.pk}/foto", {"foto": SimpleUploadedFile("x.png", b"nada")}, follow=True)
        self.assertContains(r, "No se pudieron guardar las fotos")

    def test_comando_optimiza_fotos_antiguas(self):
        from django.core.management import call_command
        from PIL import Image
        grande = self.png("grande.png", 3000)
        a = Prenda.objects.create(nombre="A", foto=grande)
        Prenda.objects.create(nombre="B", foto=a.foto.name)           # comparte archivo
        ruta_vieja = a.foto.path
        call_command("optimizar_fotos")
        a.refresh_from_db()
        self.assertTrue(a.foto.name.endswith(".webp"))
        self.assertEqual(Prenda.objects.filter(foto=a.foto.name).count(), 2)
        import os
        self.assertFalse(os.path.exists(ruta_vieja))
        with Image.open(a.foto.path) as im:
            self.assertLessEqual(im.width, 900)
        nombre = a.foto.name
        call_command("optimizar_fotos")                               # repetirlo no cambia nada
        a.refresh_from_db()
        self.assertEqual(a.foto.name, nombre)

    def test_imagen_demasiado_grande_se_rechaza_sin_decodificarla(self):
        from io import BytesIO
        from PIL import Image
        buf = BytesIO()
        Image.new("L", (5000, 3000), 0).save(buf, "PNG")           # 15 MP, pesa muy poco
        self.assertLess(len(buf.getvalue()), 5 * 1024 * 1024)
        grande = SimpleUploadedFile("g.png", buf.getvalue(), "image/png")
        r = self.client.post("/prendas", {"nombre": "A", "cantidad": 1, "foto": grande})
        self.assertContains(r, "demasiado grande")
        self.assertEqual(Prenda.objects.count(), 0)

    def test_comando_salta_las_fotos_demasiado_grandes(self):
        from io import BytesIO
        from django.core.management import call_command
        from PIL import Image
        buf = BytesIO()
        Image.new("L", (5000, 3000), 0).save(buf, "PNG")
        p = Prenda.objects.create(nombre="A", foto=SimpleUploadedFile("g.png", buf.getvalue(), "image/png"))
        nombre = p.foto.name
        call_command("optimizar_fotos")
        p.refresh_from_db()
        self.assertEqual(p.foto.name, nombre)                         # intacta

    def test_solo_administradores(self):
        p = Prenda.objects.create(nombre="A")
        self.client.logout()
        r = self.client.post(f"/prendas/{p.pk}/foto", {"foto": self.png()})
        self.assertEqual(r.status_code, 302)
        self.assertIn("login", r["Location"])
        self.assertEqual(Prenda.objects.get(pk=p.pk).foto.name, "")
