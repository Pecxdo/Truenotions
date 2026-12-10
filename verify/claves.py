"""
Claves de TrueNotions.  ESTE ARCHIVO ES IDÉNTICO EN EL GRABADOR Y EN EL SERVIDOR.

Una sola clave maestra (32 bytes) genera todas las demás:

  clave maestra (solo en la bóveda cifrada del PC)
   ├── admin   → claves 0, 3 y 4 de cada chip (configurar / restaurar). NUNCA sale del PC.
   ├── meta    → clave 1, igual en todos los chips (descifra UID + contador)
   └── archivo → clave 2, distinta para cada chip (firma cada lectura)

El servidor solo recibe la "clave de verificación" = meta + archivo (64 caracteres hex).
Con ella puede comprobar lecturas, pero no puede reconfigurar ni bloquear chips.
"""
from __future__ import annotations

import hashlib
import hmac

from Crypto.Cipher import AES
from Crypto.Hash import CMAC

VERSION_CLAVES = 1


def _sub(master: bytes, etiqueta: str) -> bytes:
    return hmac.new(master, f"TrueNotions {etiqueta} v1".encode(), hashlib.sha256).digest()[:16]


def _diversificar(base: bytes, uid: bytes, etiqueta: bytes) -> bytes:
    """Clave única por chip: AES-CMAC(base, 0x01 || UID || etiqueta)  (estilo NXP AN10922)."""
    if len(uid) != 7:
        raise ValueError("el UID debe tener 7 bytes")
    return CMAC.new(base, ciphermod=AES).update(b"\x01" + uid + etiqueta).digest()


class ClavesVerificacion:
    """Lo que necesita el servidor."""

    def __init__(self, meta: bytes, archivo: bytes):
        assert len(meta) == 16 and len(archivo) == 16
        self.meta = meta
        self.archivo = archivo

    @classmethod
    def desde_hex(cls, texto: str) -> "ClavesVerificacion":
        b = bytes.fromhex(texto.strip())
        if len(b) != 32:
            raise ValueError("la clave de verificación debe tener 64 caracteres hex")
        return cls(b[:16], b[16:])

    def a_hex(self) -> str:
        return (self.meta + self.archivo).hex().upper()

    def clave_meta(self) -> bytes:                 # clave 1 (todos los chips)
        return self.meta

    def clave_archivo(self, uid: bytes) -> bytes:  # clave 2 (por chip)
        return _diversificar(self.archivo, uid, b"TN-K2")

    def token_api(self) -> str:
        """Token para que el grabador registre prendas en el servidor."""
        return hmac.new(self.meta + self.archivo, b"TrueNotions api v1", hashlib.sha256).hexdigest()


class ClavesMaestras(ClavesVerificacion):
    """Lo que tiene el grabador (desbloqueado con la contraseña de la bóveda)."""

    def __init__(self, master: bytes):
        if len(master) != 32:
            raise ValueError("la clave maestra debe tener 32 bytes")
        self.admin = _sub(master, "admin")
        super().__init__(_sub(master, "meta"), _sub(master, "archivo"))

    def verificacion(self) -> ClavesVerificacion:
        return ClavesVerificacion(self.meta, self.archivo)

    def claves_chip(self, uid: bytes) -> dict[int, bytes]:
        return {
            0: _diversificar(self.admin, uid, b"TN-K0"),
            1: self.clave_meta(),
            2: self.clave_archivo(uid),
            3: _diversificar(self.admin, uid, b"TN-K3"),
            4: _diversificar(self.admin, uid, b"TN-K4"),
        }
