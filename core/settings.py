"""
Configuración del servidor de verificación.

Todo lo sensible se lee de variables de entorno (en Bot-Hosting: pestaña "Environment",
marcando "Secret"). Para probar en local puedes usar un archivo .env (ver .env.example).
"""
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


def env(name, default=None):
    return os.environ.get(name, default)


def env_bool(name, default=False):
    return str(env(name, "1" if default else "0")).lower() in ("1", "true", "yes", "si", "sí")


DEBUG = env_bool("DJANGO_DEBUG", False)

# Carpeta persistente para la base de datos y la clave secreta
DATA_DIR = Path(env("DATA_DIR", BASE_DIR / "data"))
DATA_DIR.mkdir(parents=True, exist_ok=True)


def _secret_key():
    """Usa DJANGO_SECRET_KEY si existe; si no, genera una y la guarda en data/ (se crea una sola vez)."""
    if env("DJANGO_SECRET_KEY"):
        return env("DJANGO_SECRET_KEY")
    path = DATA_DIR / "secret_key"
    if not path.exists():
        import secrets
        path.write_text(secrets.token_urlsafe(64))
    return path.read_text().strip()


SECRET_KEY = _secret_key()

ALLOWED_HOSTS = [h.strip() for h in env("ALLOWED_HOSTS", "*").split(",") if h.strip()]
CSRF_TRUSTED_ORIGINS = [o.strip() for o in env("CSRF_TRUSTED_ORIGINS", "").split(",") if o.strip()]
# El proxy HTTPS de Bot-Hosting termina TLS y reenvía la petición
SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
USE_X_FORWARDED_HOST = True
# Bot-Hosting sirve la app por HTTPS: cookies del panel solo por HTTPS
HTTPS_ONLY = env_bool("HTTPS_ONLY", not DEBUG)
SESSION_COOKIE_SECURE = HTTPS_ONLY
CSRF_COOKIE_SECURE = HTTPS_ONLY
SECURE_CONTENT_TYPE_NOSNIFF = True
# Minutos que dura el enlace /c/<token> (certificado de un solo uso)
CERT_MINUTOS = max(1, int(env("CERT_MINUTOS", "10") or 10))

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "verify",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "whitenoise.middleware.WhiteNoiseMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "core.urls"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ],
        },
    },
]

WSGI_APPLICATION = "core.wsgi.application"

# SQLite guardado en la carpeta data/ (persistente en Bot-Hosting)
DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": DATA_DIR / "db.sqlite3",
    }
}

AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator"},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
]

LANGUAGE_CODE = "es"
TIME_ZONE = env("TIME_ZONE", "America/Santo_Domingo")
USE_I18N = True
USE_TZ = True

# Fotos de las prendas (persistentes, dentro de data/); se sirven solo desde el certificado
MEDIA_ROOT = DATA_DIR / "media"

STATIC_URL = "static/"
STATIC_ROOT = BASE_DIR / "staticfiles"
STORAGES = {
    "default": {"BACKEND": "django.core.files.storage.FileSystemStorage"},
    "staticfiles": {"BACKEND": "whitenoise.storage.CompressedManifestStaticFilesStorage"},
}
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

# ---------------------------------------------------------------------------
# Claves de los chips NTAG 424 DNA
#
#  TN_VERIFY_KEY (recomendado): 64 caracteres hex que da el grabador (opción 4).
#      Clave distinta por chip derivada del UID. Solo permite verificar, no grabar.
#  Sin TN_VERIFY_KEY: claves fijas SDM_META_READ_KEY / SDM_FILE_READ_KEY,
#      o las de fábrica (todo ceros) = modo pruebas.
# ---------------------------------------------------------------------------
from verify.claves import ClavesVerificacion  # noqa: E402

_ZERO = "0" * 32
TN_VERIFY = ClavesVerificacion.desde_hex(env("TN_VERIFY_KEY")) if env("TN_VERIFY_KEY") else None

if TN_VERIFY:
    SDM_META_READ_KEY = TN_VERIFY.clave_meta()
    SDM_FILE_READ_KEY = TN_VERIFY.clave_archivo          # función: uid -> clave
    USING_FACTORY_KEYS = False
    import hashlib as _h
    TN_HUELLA = _h.sha256(bytes.fromhex(TN_VERIFY.a_hex())).hexdigest()[:12].upper()
    TN_API_TOKEN = TN_VERIFY.token_api()
else:
    SDM_META_READ_KEY = bytes.fromhex(env("SDM_META_READ_KEY", _ZERO))
    SDM_FILE_READ_KEY = bytes.fromhex(env("SDM_FILE_READ_KEY", _ZERO))
    USING_FACTORY_KEYS = SDM_META_READ_KEY == bytes(16) or SDM_FILE_READ_KEY == bytes(16)
    TN_HUELLA = None
    TN_API_TOKEN = None

MODO_CLAVES = "propias" if TN_VERIFY else ("fabrica" if USING_FACTORY_KEYS else "fijas")

# El simulador genera enlaces válidos: solo se permite con las claves de fábrica.
SIMULATOR_ENABLED = env_bool("SIMULATOR_ENABLED", True) and USING_FACTORY_KEYS
