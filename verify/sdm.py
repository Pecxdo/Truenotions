"""
Verificación de Secure Dynamic Messaging (SDM / SUN) del NXP NTAG 424 DNA.

Basado en la nota de aplicación NXP AN12196 ("NTAG 424 DNA features and hints").

El chip añade dos valores a la URL en cada lectura:
  - picc_data (32 hex): UID + contador de lecturas, cifrados con AES-128 (clave "SDM Meta Read").
  - cmac      (16 hex): firma truncada que prueba que la lectura la generó el chip auténtico
                        (clave "SDM File Read").
"""
from __future__ import annotations

import os
from dataclasses import dataclass

from Crypto.Cipher import AES
from Crypto.Hash import CMAC

ZERO_KEY = bytes(16)


class SDMError(Exception):
    """Datos mal formados (no son hex, longitud incorrecta, etc.)."""


@dataclass
class PICCData:
    uid: bytes | None
    counter: int | None
    counter_bytes: bytes | None

    @property
    def uid_hex(self) -> str:
        return self.uid.hex().upper() if self.uid else ""


def parse_hex(value: str, length: int, name: str) -> bytes:
    value = (value or "").strip()
    if len(value) != length * 2:
        raise SDMError(f"{name}: se esperaban {length * 2} caracteres hex, llegaron {len(value)}")
    try:
        return bytes.fromhex(value)
    except ValueError as exc:
        raise SDMError(f"{name}: no es hexadecimal válido") from exc


def decrypt_picc_data(meta_key: bytes, enc: bytes) -> PICCData:
    """Descifra PICCData (AN12196 §4.4.2). AES-128-CBC con IV en ceros."""
    plain = AES.new(meta_key, AES.MODE_CBC, iv=bytes(16)).decrypt(enc)
    tag = plain[0]
    uid_mirror = bool(tag & 0x80)
    ctr_mirror = bool(tag & 0x40)
    uid_len = tag & 0x0F

    # Con la clave equivocada el byte de cabecera sale aleatorio: lo detectamos aquí.
    if uid_mirror and uid_len != 7:
        raise SDMError("picc_data no se pudo descifrar (clave incorrecta o datos alterados)")
    if not uid_mirror and not ctr_mirror:
        raise SDMError("picc_data no se pudo descifrar (clave incorrecta o datos alterados)")

    pos = 1
    uid = None
    if uid_mirror:
        uid = plain[pos:pos + 7]
        pos += 7
    ctr_bytes = None
    counter = None
    if ctr_mirror:
        ctr_bytes = plain[pos:pos + 3]
        counter = int.from_bytes(ctr_bytes, "little")
    return PICCData(uid=uid, counter=counter, counter_bytes=ctr_bytes)


def session_mac_key(file_key: bytes, uid: bytes | None, ctr_bytes: bytes | None) -> bytes:
    """KSesSDMFileReadMAC = CMAC(K_SDMFileRead, SV2)  (AN12196 §4.4.3)."""
    sv2 = bytes([0x3C, 0xC3, 0x00, 0x01, 0x00, 0x80]) + (uid or b"") + (ctr_bytes or b"")
    if len(sv2) % 16:
        sv2 += bytes(16 - len(sv2) % 16)
    return CMAC.new(file_key, ciphermod=AES).update(sv2).digest()


def compute_sdm_mac(file_key: bytes, picc: PICCData, mac_input: bytes = b"") -> bytes:
    """SDMMAC = 8 bytes impares del CMAC de sesión sobre los datos de entrada."""
    k_ses = session_mac_key(file_key, picc.uid, picc.counter_bytes)
    full = CMAC.new(k_ses, ciphermod=AES).update(mac_input).digest()
    return full[1::2]


@dataclass
class VerifyResult:
    valid: bool
    picc: PICCData | None
    error: str = ""
    mac_mode: str = ""  # "vacio" o "url"


def verify(picc_hex: str, cmac_hex: str, meta_key: bytes, file_key,
           url_mac_inputs: list[bytes] | None = None) -> VerifyResult:
    """
    Verifica una lectura. file_key puede ser una clave fija (bytes) o una función
    uid -> clave (claves distintas por chip). Primero prueba con entrada MAC vacía (MAC Input Offset = MAC Offset,
    la configuración recomendada). Si no coincide, prueba con las variantes de URL que se pasen
    (cuando el chip se configuró con MAC Input Offset = 7, que firma la propia URL).
    """
    try:
        enc = parse_hex(picc_hex, 16, "picc_data")
        mac = parse_hex(cmac_hex, 8, "cmac")
        picc = decrypt_picc_data(meta_key, enc)
    except SDMError as exc:
        return VerifyResult(valid=False, picc=None, error=str(exc))

    if callable(file_key):
        if not picc.uid:
            return VerifyResult(valid=False, picc=picc, error="El chip no envía su UID")
        file_key = file_key(picc.uid)

    candidates: list[tuple[str, bytes]] = [("vacio", b"")]
    candidates += [("url", data) for data in (url_mac_inputs or [])]
    for mode, data in candidates:
        if _consteq(compute_sdm_mac(file_key, picc, data), mac):
            return VerifyResult(valid=True, picc=picc, mac_mode=mode)
    return VerifyResult(valid=False, picc=picc, error="La firma (cmac) no coincide")


def _consteq(a: bytes, b: bytes) -> bool:
    import hmac
    return hmac.compare_digest(a, b)


# ---------------------------------------------------------------------------
# Utilidades para pruebas (simulador) y para preparar las URLs de los chips
# ---------------------------------------------------------------------------

def simulate(meta_key: bytes, file_key: bytes, uid: bytes, counter: int) -> tuple[str, str]:
    """Genera picc_data y cmac exactamente como lo haría un chip real (solo para pruebas)."""
    ctr_bytes = counter.to_bytes(3, "little")
    plain = bytes([0xC7]) + uid + ctr_bytes + os.urandom(5)
    enc = AES.new(meta_key, AES.MODE_CBC, iv=bytes(16)).encrypt(plain)
    picc = PICCData(uid=uid, counter=counter, counter_bytes=ctr_bytes)
    mac = compute_sdm_mac(file_key, picc)
    return enc.hex().upper(), mac.hex().upper()


PICC_PLACEHOLDER = "0" * 32
MAC_PLACEHOLDER = "0" * 16
# Estructura del archivo NDEF: NLEN(2) + cabecera de registro D1 01 LEN 55 + código de prefijo (1)
URI_START_OFFSET = 7


def tag_template(host_and_path: str, picc_param: str = "e", mac_param: str = "c") -> dict:
    """
    Devuelve el texto exacto para el campo "URI Data" de TagXplorer (protocolo https://)
    y los offsets que hay que poner en Change File Settings.
    """
    base = host_and_path.strip()
    for prefix in ("https://", "http://"):
        if base.startswith(prefix):
            base = base[len(prefix):]
    sep = "&" if "?" in base else "?"
    uri = f"{base}{sep}{picc_param}={PICC_PLACEHOLDER}&{mac_param}={MAC_PLACEHOLDER}"
    picc_index = uri.index(f"{picc_param}={PICC_PLACEHOLDER}") + len(picc_param) + 1
    mac_index = uri.rindex(f"{mac_param}={MAC_PLACEHOLDER}") + len(mac_param) + 1
    return {
        "uri_data": uri,
        "length": len(uri),
        "picc_offset": URI_START_OFFSET + picc_index,
        "mac_offset": URI_START_OFFSET + mac_index,
        "mac_input_offset": URI_START_OFFSET + mac_index,
    }
