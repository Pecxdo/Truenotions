"""
Punto de entrada para Bot-Hosting (ejecuta main.py al arrancar).

1. Carga variables de un archivo .env si existe (para pruebas en local).
2. Prepara la base de datos y los archivos del panel.
3. Crea el usuario del panel si se configuraron ADMIN_USER y ADMIN_PASSWORD.
4. Arranca el servidor web en el puerto que asigne el hosting.
"""
import os
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE_DIR))


def load_dotenv(path):
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


def main():
    load_dotenv(BASE_DIR / ".env")
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "core.settings")

    import django
    from django.core.management import call_command

    django.setup()
    call_command("migrate", interactive=False, verbosity=1)
    call_command("collectstatic", interactive=False, verbosity=0)
    call_command("optimizar_fotos")   # reduce las fotos ya subidas (no hace nada si ya están optimizadas)

    user, password = os.environ.get("ADMIN_USER"), os.environ.get("ADMIN_PASSWORD")
    if user and password:
        from django.contrib.auth import get_user_model
        User = get_user_model()
        if not User.objects.filter(username=user).exists():
            User.objects.create_superuser(username=user, email="", password=password)
            print(f"Usuario del panel creado: {user}")

    from django.conf import settings
    if settings.USING_FACTORY_KEYS:
        print("AVISO: usando las claves de fábrica (modo de pruebas).")

    # Bot-Hosting / Pterodactyl suelen indicar el puerto en SERVER_PORT
    port = int(os.environ.get("SERVER_PORT") or os.environ.get("PORT") or 8080)
    from waitress import serve
    from core.wsgi import application

    print(f"Servidor de verificación escuchando en 0.0.0.0:{port}")
    serve(application, host="0.0.0.0", port=port, threads=8)


if __name__ == "__main__":
    main()
