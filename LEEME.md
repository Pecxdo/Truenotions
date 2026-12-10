# Servidor de verificación TrueNotions (Django)

Recibe las lecturas de los chips NTAG 424 DNA y dice si la prenda es auténtica:

| Resultado | Cuándo sale |
|---|---|
| ✅ **Prenda auténtica** | La firma es válida y el contador es nuevo |
| ⚠️ **Enlace ya utilizado** | La firma es válida pero el enlace ya se usó (alguien lo copió) |
| ❌ **No se pudo verificar** | La firma es falsa o los datos están alterados |
| ❌ **Certificado dado de baja** | El chip fue desactivado en el panel |

## Páginas

| Dirección | Para qué |
|---|---|
| `/` | Estado del servidor y el texto exacto para escribir en el chip |
| `/v?e=…&c=…` | Verificación (la URL que va en los chips) |
| `/tag?picc_data=…&cmac=…` | Igual, con el formato del servidor de pruebas de NXP |
| `/plantilla` | Calcula el texto y los offsets para cualquier dirección |
| `/simulador` | Prueba sin chip (solo con claves de fábrica) |
| `/prendas` | Crear prendas o tandas numeradas (1/N…) para que el grabador las grabe |
| `/panel/` | Ver chips, prendas y lecturas; anular prendas; dar de baja chips |
| `/salud` | Comprobación rápida de que el servidor está vivo |
| `/api/estado` | Modo de claves y huella (lo usa el grabador) |
| `/api/registrar`, `/api/pendientes`, `/api/vincular`, `/api/liberar` | Comunicación con el grabador (requieren token) |

## Subir a Bot-Hosting

1. **Deploy an application → From an archive** y sube `truenotions-verify.zip`.
2. En **Startup**: Runtime **Python**, archivo de entrada **`main.py`**. Guarda.
3. En **Environment** añade (marca **Secret** en las contraseñas y claves):
   - `ADMIN_USER` = el usuario que quieras para el panel
   - `ADMIN_PASSWORD` = una contraseña fuerte
4. En **Domains** pulsa **Activate**. Te dará una dirección `https://….apps.bot-hosting.cloud`.
5. Arranca el servidor. En la consola debe salir `Servidor de verificación escuchando en 0.0.0.0:PUERTO`.
6. Abre tu dirección en el navegador: la página de inicio te muestra el texto exacto para el chip y los offsets.

> El servidor escucha en el puerto de la variable `SERVER_PORT` (o `PORT`). Si Bot-Hosting usa otro nombre, añádelo en Environment como `SERVER_PORT` con el número de la pestaña de red.

## Escribir un chip para este servidor

1. Abre la página de inicio del servidor y copia el texto de **URI Data**.
2. En TagXplorer: **Mirroring Features → NTAG 424 DNA**, protocolo `https://`, pega el texto y **Write To Tag**.
3. **NTAG 424 DNA → Security Management → Authenticate First** (clave 00, todo ceros).
4. **Get / Change File Settings** → **Get File Settings**, y luego:
   - Marca **SDM and Mirroring**, **UID (for mirroring)** y **SDM Read Counter**
   - **SDM Meta Read Access Key = 00**, **SDM File Read Access Key = 00**
   - Pon los offsets que muestra la página de inicio (PICC Data, MAC Input y MAC)
   - **Change File Settings**
5. Acerca el móvil: debe salir **Prenda auténtica**. Acércalo otra vez y vuelve a salir auténtica con el número de lectura más alto.

El servidor acepta tanto *MAC Input Offset = MAC Offset* (recomendado) como *MAC Input Offset = 7* (lo que sugiere TagXplorer).

## Claves propias (demo y producción)

Usa el **Grabador de chips** (otro zip). La primera vez crea una bóveda cifrada y te da:

- `TN_VERIFY_KEY` = 64 caracteres hex → ponlo en Bot-Hosting → **Environment**, marcado como **Secret**, y reinicia.

Con eso:
- La página de inicio muestra **"Claves propias activas"** y una **huella** (debe coincidir con la del grabador).
- Cada chip tiene una clave distinta derivada de su UID.
- El simulador se apaga solo y desaparece el aviso de "Modo de pruebas".
- El grabador registra cada prenda en `/api/registrar` (protegido con un token que se deriva de la misma clave).

Esta clave **solo sirve para verificar**: no permite grabar, cambiar ni bloquear chips.

## Probar en tu ordenador (Windows)

1. Necesitas **Python 3.11 o superior** (python.org, marcando "Add python.exe to PATH").
2. Descomprime el zip y haz doble clic en **`iniciar_local.bat`**.
3. Se abre `http://localhost:8080`. Panel: usuario `admin`, contraseña `TrueNotions-local-2026` (solo en local).

Para subirlo a Bot-Hosting usa **el zip original**, no la carpeta donde lo probaste
(esa carpeta tendrá `.venv` y `data/` con tu base de datos de pruebas).

En Mac/Linux: `pip install -r requirements.txt` y luego `HTTPS_ONLY=0 python main.py`.

Pruebas automáticas: `python manage.py test verify`
