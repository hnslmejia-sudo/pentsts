# pentsts

`pentsts` es una CLI en Rust para revisar la seguridad de una URL dentro de un **alcance autorizado**. En su flujo principal, `pentsts run` planifica las comprobaciones, ejecuta las herramientas externas configuradas, captura y guarda sus salidas, las convierte en evidencias, las analiza y genera un informe completo o parcial. También conserva la importación de informes locales mediante `pentsts run --manifest`.

Las herramientas externas se ejecutan con **programa y argumentos separados (sin shell)**, con timeout, límite de salida, cancelación y terminación del árbol de procesos. El flujo autónomo incluye por defecto las 10 comprobaciones que se ejecutan realmente (2 internas y 8 herramientas empaquetadas); las ausentes, deshabilitadas o incompatibles con exclusiones quedan reflejadas en la sección de cobertura del informe. OWASP ZAP y Nmap son integraciones opcionales (opt-in) que no alteran el flujo habitual hasta que se habilitan en `herramientas.toml`.

## Instalación

### Binarios precompilados con herramientas incluidas (recomendado)

No necesitas instalar Rust ni compiladores. Las releases publicadas por el workflow incluyen en el `.zip`/`.tar.xz` de cada plataforma la carpeta `herramientas/` con versiones fijas y verificadas por SHA256 de:

- `httpx` 1.13.1, `nuclei` 3.11.1, `katana` 1.9.0, `subfinder` 2.17.0, `ffuf` 2.3.0, `gobuster` 3.8.2, `webanalyze` 0.4.6 y `naabu` 2.8.0.
- 51 plantillas curadas de Nuclei (`recursos/nuclei-templates`: 48 plantillas oficiales de exposición/misconfiguración/tecnologías más 3 propias: `directory-listing.yaml`, `dotenv-exposure.yaml` y `robots-txt.yaml`), el catálogo `technologies.json` de webanalyze y una lista de palabras común para `ffuf`/`gobuster`.
- `pentsts` detecta automáticamente `herramientas/bin` junto al ejecutable (o en el directorio padre) y no requiere editar rutas. También puedes forzar la ubicación con la variable de entorno `PENTSTS_HERRAMIENTAS`.

Instalación en Windows x64 (PowerShell 5.1 o posterior): descarga el paquete completo y verifica SHA256, instala `pentsts.exe` + `herramientas/` en `%LOCALAPPDATA%\pentsts\app`, descarga Java 17, OWASP ZAP 2.17.1 y Nmap 7.92 portables en `%LOCALAPPDATA%\pentsts\jre`, `%LOCALAPPDATA%\pentsts\zap` y `%LOCALAPPDATA%\pentsts\nmap` (con verificación de tamaño/SHA256), genera `%APPDATA%\pentsts\herramientas.toml` con ZAP en modo pasivo y Nmap habilitados y añade el directorio de `pentsts` al `PATH` del usuario:

~~~powershell
& {
    $ErrorActionPreference = 'Stop'
    $script = Join-Path $env:TEMP ('pentsts-install-' + [guid]::NewGuid().ToString('N') + '.ps1')
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest -UseBasicParsing -Uri 'https://raw.githubusercontent.com/hnslmejia-sudo/pentsts/main/scripts/install-completo.ps1' -OutFile $script -ErrorAction Stop
        powershell.exe -NoProfile -ExecutionPolicy Bypass -File $script
        if ($LASTEXITCODE -ne 0) { throw "La instalacion fallo con codigo $LASTEXITCODE." }
    }
    finally {
        if (Test-Path -LiteralPath $script) { Remove-Item -LiteralPath $script }
    }
}
~~~

También puedes descargar manualmente `pentsts-x86_64-pc-windows-msvc.zip` desde [Releases](https://github.com/hnslmejia-sudo/pentsts/releases/latest), descomprimirlo y ejecutar `pentsts.exe` desde la carpeta extraída (conservando `herramientas/` al lado del ejecutable).

En Linux y macOS Intel, el instalador completo descarga el `.tar.xz` con herramientas incluidas, verifica SHA256, instala en `~/.local/share/pentsts/app` y crea el enlace `~/.local/bin/pentsts`:

~~~sh
curl --proto '=https' --tlsv1.2 -LsSf https://raw.githubusercontent.com/hnslmejia-sudo/pentsts/main/scripts/install-completo.sh | sh
~~~

> Nota: las releases actuales incluyen Windows x64, Linux x64/ARM (gnu y musl) y macOS Intel. El binario de macOS ARM (`aarch64-apple-darwin`) está omitido temporalmente porque GitHub Actions cancela ese job sin asignar runner; se puede reactivar cuando haya capacidad estable.

Comprueba la instalación con `pentsts --version` y `pentsts --help`. Si PowerShell no encuentra `pentsts` después de instalarlo, abre una terminal nueva. El `.msi` y los instaladores `pentsts-installer.ps1`/`.sh` generados por cargo-dist instalan solo el ejecutable `pentsts`; para obtener el paquete con herramientas usa el instalador completo o el `.zip`/`.tar.xz`.

Si ya clonaste el repositorio, los scripts incluidos `scripts/install-completo.ps1` y `scripts/install-completo.sh` hacen la misma instalación completa. El flujo [Instalacion Windows](.github/workflows/install-windows.yml) y las pruebas de cargo-dist verifican la descarga y el instalador.

### Desde el código fuente

Instala Rust estable con Cargo, abre una terminal en la carpeta del proyecto y compila. La compilación y el flujo local se verificaron en Windows. [Instalación oficial de Rust](https://rust-lang.org/tools/install/)

~~~powershell
cargo install --path . --locked
pentsts --version
pentsts --help
~~~

Para compilar y ejecutar desde la copia de trabajo: `cargo run --locked -- --help`.

## Dependencias por plataforma

El binario de `pentsts` no necesita Rust en tiempo de ejecución. Las herramientas externas son opcionales: solo se ejecutan las que estén habilitadas en `herramientas.toml` y disponibles en el sistema; las ausentes se registran sin abortar el resto.

| Componente | Windows x64 | Linux x64/ARM | macOS Intel |
| --- | --- | --- | --- |
| `pentsts` | Binario precompilado o `cargo install` | Binario precompilado o `cargo install` | Binario precompilado o `cargo install` |
| `http-head`, `whois-rdap` | Comprobaciones internas (sin instalación adicional) | Internas | Internas |
| `httpx`, `nuclei`, `katana`, `subfinder`, `ffuf`, `gobuster`, `webanalyze`, `naabu` | **Incluidos en el paquete** (`herramientas/bin`), habilitados por defecto | **Incluidos en el paquete** (`herramientas/bin`) | **Incluidos en el paquete** (`herramientas/bin`) |
| `nmap` | Instalado por el instalador completo (no va dentro del zip; destino `%LOCALAPPDATA%\pentsts\nmap`) y habilitado en `herramientas.toml` | Opcional: instalación externa en `PATH` o `ruta` configurada | Opcional: instalación externa |

El flujo autónomo ejecuta 10 comprobaciones: `http-head` y `whois-rdap` internas más las 8 herramientas incluidas. No requiere instalar integraciones externas adicionales. Los clientes HTTP internos usan `rustls`; no necesitan OpenSSL del sistema para `pentsts`.

## Primera revisión autónoma

~~~powershell
pentsts config target http://127.0.0.1:3000
pentsts run
~~~

Si instalaste el paquete completo no necesitas copiar `ejemplos/herramientas.toml`: los valores predeterminados detectan automáticamente las herramientas incluidas (`httpx`, `nuclei` con sus plantillas curadas, `katana`, `subfinder`, `webanalyze`, `naabu`, `ffuf` y `gobuster` con la lista común) y activan las comprobaciones internas. Copia `ejemplos/herramientas.toml` como `herramientas.toml` solo si quieres personalizar rutas, argumentos, timeouts o deshabilitar alguna herramienta.

`pentsts run` sin `--manifest`:

1. Valida el alcance y las exclusiones del objetivo.
2. Carga la configuración de herramientas y planifica las 10 comprobaciones activas por defecto (más ZAP o Nmap si se habilitaron explícitamente).
3. Ejecuta las operaciones CLI/API/internas (respetando concurrencia, pausa, timeouts y límites de salida) y omite las deshabilitadas, las que no aplican al objetivo o las incompatibles con exclusiones, dejando el motivo.
4. Guarda por operación herramienta, versión, argumentos redactados, fechas, duración, estado, código de salida y referencias a stdout/stderr/archivo de resultado.
5. Convierte las salidas en evidencias, analiza, valida y sintetiza; los resultados de escáneres quedan como observaciones sujetas a validación.
6. Presenta el informe por terminal, guarda el JSON de la ejecución y guarda automáticamente una copia del informe en Markdown en la carpeta de Descargas del usuario.

Opciones de `run`:

| Opción | Uso |
| --- | --- |
| `--tools <archivo.toml>` | Usa una configuración de herramientas concreta en lugar de buscarla automáticamente. |
| `--manifest <archivo.toml>` | Modo de importación de informes locales (compatibilidad). |
| `--max-muestra <n>` | Número de observaciones incluidas en el resumen de cada evidencia (por defecto `5`; con `0` no se incluye extracto y se registra la limitación). |

## Configuración

La configuración del usuario se guarda en el archivo `config.toml` dentro del directorio de configuración del sistema (en Windows `%APPDATA%\pentsts\config.toml`; en Linux/macOS el directorio de configuración de usuario de `directories`). La API key de OpenCode nunca se escribe ahí: se guarda en el almacén de credenciales del sistema.

### `config target <url>`

Guarda una URL HTTP o HTTPS y establece el alcance inicial: host exacto, ruta `/`, sin exclusiones. Rechaza URL con credenciales o esquemas distintos de HTTP/HTTPS. La URL se conserva tal cual se indica, incluida la barra final: si el servicio distingue `https://api.ejemplo.test/api/v2/` de `https://api.ejemplo.test/api/v2`, usa exactamente la forma que espere (confírmala con `curl` antes de lanzar la revisión).

Para ampliar rutas, dominios o añadir exclusiones, edita el bloque `[alcance]` de `config.toml` (los mismos campos del tipo `Alcance`: `objetivo`, `dominios`, `rutas`, `exclusiones`).

### `config model`

~~~powershell
pentsts config model proveedor/modelo --variant low
~~~

Pide la API key de OpenCode por terminal oculta, consulta el catálogo de modelos de la cuenta en `https://opencode.ai/console/api/v1/models` y valida el modelo y la variante antes de guardarlos. La API key se conserva en el almacén de credenciales del sistema.

- Acepta `proveedor/modelo` (por ejemplo `opencode-go/deepseek-v4.1-flash` o `opencode/deepseek-v4.1-flash-free`) o solo el ID para el proveedor `opencode`.
- `--variant default` no envía esfuerzo de razonamiento. Otras variantes deben figurar en `capabilities.reasoning.effort` del modelo en el catálogo (por ejemplo `low`, `medium`, `high`, `max`).
- Si el modelo no figura en el catálogo, el comando lo rechaza antes de guardar nada. Los IDs disponibles son los que devuelve ese endpoint para la cuenta; no se listan desde la CLI.
- En PowerShell no escribas los marcadores `<modelo>`/`<variante>`: los signos `<` y `>` son operadores de redirección. Usa el nombre real.

### `herramientas.toml`

Ubicaciones de búsqueda para `pentsts run`:

1. `./herramientas.toml` en el directorio actual.
2. `herramientas.toml` en el directorio de configuración del usuario (en Windows `%APPDATA%\pentsts\herramientas.toml`).
3. Si no existe ninguno, se usan los valores predeterminados del catálogo.

El archivo de ejemplo utilizable está en [`ejemplos/herramientas.toml`](ejemplos/herramientas.toml). También puedes generar una plantilla con las mismas claves desde el código (`config_herramientas::ejemplo_toml`).

~~~toml
[ajustes]
concurrencia = 1                    # 1..=4; límite conservador por defecto
pausa_entre_operaciones_ms = 250    # pausa entre operaciones del mismo trabajador

[herramientas."http-head"]
habilitada = true

[herramientas."whois-rdap"]
habilitada = true

[herramientas."httpx"]
habilitada = true
ruta = "httpx"
argumentos = ["-u", "{url}", "-json", "-silent", "-no-color"]
timeout_segundos = 60
limite_salida_bytes = 1048576
# version_minima = "1.6.0"

[herramientas."ffuf"]
habilitada = true
ruta = "ffuf"
argumentos = ["-u", "{url_fuzz}", "-w", "{recursos}/wordlists/common.txt", "-of", "json", "-o", "{salida}", "-s", "-t", "2", "-rate", "20", "-timeout", "5", "-fc", "404", "-ac"]
timeout_segundos = 300
limite_salida_bytes = 1048576
~~~

| Campo | Uso |
| --- | --- |
| `habilitada` | Activa o desactiva la operación. Si se omite, queda activa por defecto salvo ZAP y Nmap, que son opt-in y solo se incluyen con `habilitada = true`. |
| `ruta` | Programa o ruta del ejecutable; si se omite se usa la clave de la herramienta. |
| `argumentos` | Lista de argumentos separados. Si se omite se usan los predeterminados del catálogo. Se sustituyen `{url}`, `{url_fuzz}` (URL base con `/FUZZ`), `{host}`, `{puerto}`, `{dominio}`, `{salida}`, `{recursos}` (carpeta `herramientas/` empaquetada), `{zap_home}` (directorio temporal de ZAP) y `{zap_plan}` (plan YAML generado) sin pasar por un shell. |
| `argumentos_version` | Argumentos separados para consultar la versión. Por defecto `--version`; ZAP usa `-version`. Si se lanza ZAP con `java -jar`, configura aquí la lista correspondiente. |
| `modo` | Solo para `zap`: `pasivo` (por defecto) o `activo`. El modo activo debe habilitarse de forma explícita y solo sobre objetivos con autorización expresa. |
| `timeout_segundos` | Tiempo máximo de la operación (por defecto 60; 120 para subfinder/naabu; 300 para nmap/nuclei/ffuf/gobuster; 600 para zap). Al vencer se termina el árbol de procesos. |
| `limite_salida_bytes` | Máximo guardado de stdout/stderr (por defecto 1048576); el resto se drena para evitar bloqueos y se marca salida truncada. |
| `version_minima` | Versión mínima esperada; se verifica con los argumentos de versión y, si no se puede comprobar o es menor, la operación se omite como incompatible. |

El archivo de ejemplo completo incluye las 10 comprobaciones activas por defecto y las secciones opcionales de Nmap y ZAP (deshabilitadas); las claves retiradas (`testssl.sh`, `nikto`, SQLMap, Metasploit, CVSS, Wappalyzer, Burp, Dradis/PwnDoc) ya no forman parte del catálogo ni del flujo automatizado.

Los argumentos guardados en la ejecución se redactan (contraseñas, tokens, claves, cookies, etc.). Los procesos no se ejecutan mediante shell.

## Catálogo e integraciones

| Clave | Capacidad | Integración y operación permitida |
| --- | --- | --- |
| `http-head` | Interno | Comprobación HEAD sin seguir redirecciones; registra estado HTTP, HSTS y redirecciones no seguidas (valida si el destino está en alcance). |
| `whois-rdap` | API | Consulta RDAP por HTTPS usando el bootstrap de IANA para el TLD, con User-Agent y búsqueda del dominio registrado (por ejemplo `web.app` para un subdominio de Firebase); no aplica a IP. |
| `webanalyze` | CLI | Webanalyze 0.4.6 (tecnologías compatibles con Wappalyzer) con salida JSON y el catálogo `technologies.json` empaquetado. |
| `subfinder` | CLI | Enumeración pasiva de subdominios por dominio; no aplica a IP. |
| `httpx` | CLI | httpx de ProjectDiscovery con salida JSONL. |
| `naabu` | CLI | Naabu 2.8.0 sobre el host con escaneo TCP connect (sin privilegios ni Npcap), top 100 puertos, salida JSONL. |
| `nmap` | CLI (opt-in) | Nmap sobre el host con escaneo TCP connect sin privilegios (`-sT`), detección de servicios/versiones (`-sV --version-light`), `-Pn -n`, top 100 puertos y salida XML oficial (`-oX -`). |
| `katana` | CLI | Descubrimiento de rutas; se omite si el alcance tiene exclusiones. |
| `nuclei` | CLI | Nuclei con plantillas curadas de exposición/misconfiguración/tecnologías y salida JSONL; se omite con exclusiones. |
| `ffuf` | CLI | ffuf con la lista común incluida y límites conservadores (`-t 2 -rate 20 -timeout 5 -fc 404 -ac`); se omite con exclusiones. |
| `gobuster` | CLI | Gobuster en modo directorios con la lista común incluida y 5 hilos; detecta respuestas comodín (incluidas 401/403) y añade `--exclude-length`; se omite con exclusiones. |
| `zap` | CLI (opt-in) | OWASP ZAP mediante Automation Framework; por defecto modo pasivo (spider + passive scan) y modo activo solo con `modo = "activo"`; soporta autenticación Bearer/JWT, login form/json/http, OpenAPI, GraphQL y exclusiones mediante `includePaths`/`excludePaths`. |

Las 10 claves activas por defecto se ejecutan por CLI, API o son comprobaciones internas; `zap` y `nmap` son integraciones opcionales que requieren una instalación externa y se activan explícitamente con `habilitada = true`. El resto de integraciones descartadas para el flujo automatizado (testssl.sh, Nikto, SQLMap, Metasploit, CVSS, Wappalyzer, Burp, Dradis y PwnDoc) quedan fuera como mejora futura. La ayuda de una herramienta no se considera una comprobación ejecutada.

### OWASP ZAP opcional (opt-in)

`zap` se ejecuta como herramienta CLI externa generando un plan YAML de Automation Framework y esperando a que termine. No está empaquetado en las releases y queda fuera del plan mientras no se incluya `habilitada = true` en `[herramientas."zap"]`. Requiere una instalación de OWASP ZAP con Java y los add-ons de Automation Framework, Spider, Passive Scanner y Report Generation.

~~~toml
[herramientas."zap"]
habilitada = true
ruta = "zap.sh"                    # En Windows: "zap.bat". También "java" con ["-jar", "<ruta>/zap.jar", ...]
modo = "pasivo"                    # pasivo | activo
argumentos = ["-cmd", "-silent", "-dir", "{zap_home}", "-autorun", "{zap_plan}"]
argumentos_version = ["-version"]
timeout_segundos = 600
# semillas = ["https://api.ejemplo.test/api/v2/items"]  # opcional, dentro del alcance

[herramientas."zap".autenticacion]
tipo = "bearer"                    # bearer (alias jwt) | form | json | http
token_env = "PENTSTS_ZAP_TOKEN"    # nombre de la variable con el JWT; nunca el token
~~~

Ejecuta `pentsts run` con el token en el entorno del proceso: en PowerShell `$env:PENTSTS_ZAP_TOKEN = "<jwt>"; pentsts run` (no lo guardes en `herramientas.toml`). El valor debe ser el `access_token` vigente de un JWT admitido por el objetivo, sin comillas ni el prefijo `Bearer` (si lo incluyes, se acepta igualmente). Esta autenticación se aplica solo a ZAP; las demás herramientas (httpx, Katana, Nuclei, ffuf, Gobuster) no reciben el token, por lo que sus respuestas 401 no indican que el token sea inválido. Para `form`/`json`/`http`, sustituye la sección `autenticacion` por `login_request_url`, `cuerpo_login`, `usuario_env` y `password_env` como se muestra en `ejemplos/herramientas.toml`.

- **Modo pasivo (por defecto):** ejecuta `spider` + `passiveScan-wait` y genera un informe `traditional-json`. El rastreo también realiza solicitudes al objetivo; “pasivo” significa que no se ejecuta `activeScan`.
- **Modo activo:** añade el job `activeScan` con controles conservadores (`threadPerHost = 1`, `delayInMs = 250`, fuerza baja, duración limitada) y **solo se activa de forma explícita**. Debe reservarse a objetivos con autorización expresa.
- **Modo activo persistente en un proyecto:** `pentsts run` busca primero `./herramientas.toml` en el directorio actual y después `%APPDATA%\pentsts\herramientas.toml` (Windows) o el directorio de configuración del usuario. Para usar ZAP en modo activo en todas las ejecuciones de un proyecto, copia la configuración instalada a la raíz del proyecto y cambia `modo = "activo"` manteniendo `habilitada = true`; ese archivo local tiene prioridad, no se sobrescribe al reinstalar y está incluido en `.gitignore` para no publicar rutas absolutas. El instalador sigue generando `modo = "pasivo"` por defecto.
- **Alcance y exclusiones:** el contexto parte del objetivo configurado con su ruta (`urls` y `url` del job `spider`), las rutas autorizadas se traducen a `includePaths` (incluida `/` como todo el host) y las exclusiones a `excludePaths`; además el parser descarta cualquier instancia que no supere `AlcanceValidado`.
- **Autenticación opcional:** `[herramientas."zap".autenticacion]` admite `bearer` (alias `jwt`), `form`, `json` o `http`. Los secretos nunca se escriben en TOML ni en el plan YAML guardado: la configuración indica solo nombres de variables de entorno. Para `bearer` se usa `token_env` (el token se envía como `Authorization: Bearer <token>` mediante las variables nativas de ZAP `ZAP_AUTH_HEADER_VALUE`, `ZAP_AUTH_HEADER` y `ZAP_AUTH_HEADER_SITE`, pasadas únicamente al proceso hijo). Para `form`/`json`/`http` se usan `usuario_env` y `password_env`, el plan referencia `${VARIABLE}` y `cuerpo_login` admite los marcadores `{usuario}` y `{password}`.
- **API sin enlaces:** el contexto y el `spider` parten de la URL objetivo con su barra final si la tiene (por ejemplo `https://api.ejemplo.test/api/v2/`). La clave opcional `semillas = ["https://api.ejemplo.test/api/v2/items", ...]` en `[herramientas."zap"]` añade URLs adicionales al contexto (validadas dentro del alcance) para APIs JSON que no enlazan sus endpoints. Si la API expone OpenAPI o GraphQL, usa las secciones opcionales `[herramientas."zap".openapi]` o `[herramientas."zap".graphql]`. El modo activo usa umbral `Low` para no ocultar alertas de baja confianza y reserva tiempo del presupuesto para generar el informe antes del timeout.
- **OpenAPI y GraphQL opcionales:** `[herramientas."zap".openapi]` permite importar una definición local (`archivo`) o remota (`url`, descargada por `pentsts` con redirecciones deshabilitadas y límite de 5 MB) mediante el job `openapi`, usando `targetUrl` validado dentro del alcance. `[herramientas."zap".graphql]` configura el job `graphql` con introspección del `endpoint` o un esquema local/remoto (`schema_archivo`/`schema_url`).
- **Códigos de salida de Automation Framework:** `0` se trata como completada, `2` como completada con advertencias (se conserva el informe y se registra una limitación) y `1` como fallida. Un informe ausente o vacío se reporta como fallo, nunca como “sin hallazgos”.
- **Artefactos:** se guardan el plan YAML saneado (sin credenciales), el informe JSON, stdout/stderr y el resto de trazas de la operación. Los archivos temporales de definiciones y el directorio de trabajo de ZAP se eliminan al terminar.
- **Parser:** las alertas incluyen severidad y confianza declaradas por ZAP, CWE cuando existe y el número de instancias dentro del alcance; las instancias fuera del alcance se descartan. Las alertas quedan como hallazgos pendientes de validación y nunca se confirman automáticamente.
- **Pendiente como mejora futura:** empaquetado de ZAP/JAR/Java en las releases; por ahora es una integración externa opt-in.

### Nmap opcional (opt-in)

`nmap` se ejecuta como herramienta CLI externa sobre el host del objetivo (no sobre rutas) y no está incluido en el zip de las releases. En Windows, el instalador completo (`scripts/install-completo.ps1`) descarga Nmap 7.92 portable con verificación de tamaño y SHA256 en `%LOCALAPPDATA%\pentsts\nmap` y deja `[herramientas."nmap"]` habilitado en `%APPDATA%\pentsts\herramientas.toml`; en otras instalaciones requiere `nmap` en `PATH` o indicado en `ruta`. Sin `habilitada = true` queda fuera del plan.

~~~toml
[herramientas."nmap"]
habilitada = true
ruta = "nmap"
# Escaneo TCP connect sin privilegios, versiones y XML por stdout.
argumentos = ["-sT", "-sV", "--version-light", "-Pn", "-n", "--top-ports", "100", "-T3", "--host-timeout", "240s", "-oX", "-", "{host}"]
timeout_segundos = 300
~~~

- **Alcance:** solo se ejecuta si `habilitada = true` y se invoca contra `{host}` del objetivo. Por defecto se limita a los mismos 100 puertos más comunes que Naabu y añade `-Pn -n` para no depender de descubrimiento ICMP ni resolución inversa. Para ampliar puertos (`-p ...`) o intensidad, hazlo solo con autorización expresa y ajusta `timeout_segundos` en consecuencia.
- **Salida y parser:** usa `-oX -` para emitir el XML oficial de Nmap por `stdout`. El parser lee `<host>`, `<status>`, `<address>`, `<ports>/<port>`, `<state state="open">` y `<service>`; registra solo puertos `open` (ignora `closed`, `filtered` y `open|filtered`) con observaciones como `Servicio identificado por Nmap: 443/tcp abierto en 203.0.113.10 — https (producto: nginx; versión: 1.25.0; confianza de identificación: 10/10; método: probed)`. Si el puerto no trae nombre de servicio, registra `Puerto abierto registrado por Nmap: 8443/tcp en ...`. La confianza `conf` de Nmap (0–10) se conserva como `confianza de identificación`.
- **Importación:** el mismo XML puede importarse como informe local con `--manifest` usando la clave `nmap`.

### Parsers

Se usan parsers para `http-head`, `whois-rdap`, `webanalyze`, `subfinder`, `httpx`, `naabu`, `nmap`, `katana`, `nuclei`, `ffuf`, `gobuster` y `zap`. Para salidas CLI cuyo formato estructurado no se reconoce se genera un resumen textual de las líneas informadas por la herramienta; los hallazgos de escáneres quedan como hipótesis sujetas a validación. Una herramienta que termina sin observaciones se reporta como “ejecutada sin hallazgos”, no como fallo.

## Alcance, exclusiones y seguridad

- El objetivo, dominios, rutas y exclusiones se validan en la planificación y **antes de cada operación**.
- Las redirecciones del HEAD interno no se siguen; si el destino queda fuera del alcance se registra como limitación. Las herramientas externas que no ofrecen controles suficientes para respetar exclusiones (katana, Nuclei, ffuf y Gobuster) se **omiten** cuando el alcance tiene exclusiones. `naabu` y `nmap` validan el alcance del host antes de ejecutarse; `nmap` es opt-in y su parser solo registra puertos abiertos del XML oficial. ZAP traduce las rutas y exclusiones a `includePaths`/`excludePaths` del contexto y el parser filtra cualquier instancia que quede fuera de `AlcanceValidado`.
- Los activos descubiertos por las herramientas se registran en la sección `activos_descubiertos` (inventario) y no se mezclan con las limitaciones. No se programan comprobaciones automáticas adicionales sobre ellos; si están fuera de alcance se indica expresamente.
- Los procesos se ejecutan con `programa` y lista de argumentos separados, sin shell. Se controlan stdout y stderr simultáneamente con lectores que drenan más allá del límite guardado para evitar bloqueos.
- Al vencer el timeout o al recibir Ctrl+C se termina el árbol de procesos (`taskkill /T /F` en Windows; grupo de procesos en Unix) y se registra el estado correspondiente.
- Los límites conservadores por defecto son concurrencia 1 (máximo 4 configurable) y pausa de 250 ms entre operaciones. Ajusta la concurrencia y los argumentos con cuidado según la autorización recibida.

## Evidencias, informe y persistencia

Cada ejecución de `pentsts run` guarda automáticamente un informe en Markdown en la carpeta de Descargas del usuario (en Windows `%USERPROFILE%\Downloads\pentsts-informe-<fecha>-<host>.md`; si el nombre ya existe añade `-2`, `-3`, etc.). La base del informe es siempre determinista, generada a partir de las evidencias y la evaluación de `pentsts`. Si hay un modelo de OpenCode configurado y hubo evidencias, el Markdown incluye además una sección **Resumen de OpenCode (análisis complementario sujeto a validación)** con el texto del modelo y el consumo de tokens. El archivo se muestra con la ruta final en la última línea de la salida de `pentsts run`. Puede cambiarse la carpeta de destino con la variable de entorno `PENTSTS_DESCARGAS`.

El informe Markdown contiene: encabezado con ejecución, fecha, objetivo y estado; **Alcance autorizado**; **Alcance real**; **Resumen de OpenCode** (si está disponible); **Cobertura**; **Evidencias**; **Hallazgos**; **Evaluación del servidor**; **Limitaciones**; **Correcciones priorizadas** y **Activos descubiertos**.

Cada ejecución se guarda además en `%LOCALAPPDATA%\pentsts\ejecuciones\ejecucion-<id>.json` en Windows (directorio local de datos del usuario en otros sistemas). Los artefactos de cada operación se guardan en `ejecuciones/ejecucion-<id>/tarea-<n>.stdout.txt`, `.stderr.txt` y `.resultado.txt` cuando la herramienta escribe un archivo de salida.

Por operación se conserva: herramienta, versión detectada, argumentos redactados, inicio/fin, duración, estado (`completada`, `fallida`, `tiempo agotado`, `cancelada`, `herramienta ausente`, `versión incompatible`, `salida vacía`, `omitida`), código de salida y referencias a stdout/stderr/resultado.

El informe muestra:

- **Cobertura agrupada**: ejecutadas con resultados, ejecutadas sin hallazgos, fallidas, omitidas por herramienta ausente, deshabilitadas por configuración, omitidas por alcance/configuración y pendientes. Una ejecución sin salida se reporta como “ejecutada sin hallazgos”, no como fallo ni como evidencia faltante.
- **Alcance real**: resumen con el número de comprobaciones planificadas, con resultados, sin hallazgos, fallidas, omitidas por categoría y hallazgos confirmados/pendientes.
- **Hallazgos** con severidad, confianza, estado de validación, impacto y evidencias; los resultados de escáneres sin decisión del analista quedan pendientes.
- **Limitaciones reales** separadas del inventario de **activos descubiertos**, evaluación del servidor y correcciones priorizadas.
- **Estado completo o parcial**: si todas las comprobaciones planificadas terminan, el estado es completo; cualquier comprobación fallida, ausente, deshabilitada u omitida por alcance hace que el informe sea parcial. Las tareas internas de análisis, validación y síntesis se resumen aparte como agentes internos.

### OpenCode

La coordinación y el informe se generan siempre en Rust. Si hay modelo configurado y evidencias, se envían como máximo 30 evidencias resumidas (identificador y observación ya recortada) a OpenCode para obtener un resumen complementario en español, limitado a hallazgos, incertidumbre y correcciones. El cliente:

- Se identifica con `User-Agent: pentsts/<versión> (+https://github.com/hnslmejia-sudo/pentsts)`.
- Envía una cabecera `x-opencode-session` estable durante la ejecución (requisito de OpenCode Go para enrutar y cachear conversaciones).
- Usa el protocolo que el catálogo asigne al modelo: `responses` o `chat-completions`, con un máximo de 4096 tokens de salida.
- Adjunta como máximo 30 evidencias y registra el consumo de tokens disponible (`uso_ia`) en el informe y en el Markdown.

El texto del modelo se presenta como análisis complementario **sujeto a validación** y no crea hallazgos confirmados por sí solo. El archivo Markdown guardado automáticamente en Descargas incluye este resumen en su propia sección cuando está disponible.

Si OpenCode falla, no hay modelo configurado o no hay credencial, se conserva el análisis determinista y se añade una limitación. Los errores HTTP no catalogados incluyen el código y el mensaje devuelto por el servidor; los casos habituales se muestran así:

- **401**: OpenCode rechazó la credencial.
- **403**: la credencial no tiene acceso al recurso o la suscripción no cubre el modelo.
- **429**: OpenCode indicó un límite de solicitudes; es habitual con modelos gratuitos. El informe determinista se guarda igualmente.
- **400**: solicitud inválida; el detalle del servidor se añade a la limitación.
- **Tiempo agotado / conexión**: no hubo respuesta dentro del tiempo de espera o falló la comunicación.

## Modo de importación (`--manifest`)

`pentsts run --manifest informes.toml` mantiene la importación de informes locales sin ejecutar herramientas externas. Cada fuente va en una sección `[[informes]]`:

| Campo | Uso |
| --- | --- |
| `herramienta` | Clave del catálogo. |
| `ruta` | Ruta absoluta o relativa a la carpeta del manifiesto. |
| `referencia` | Identificador opcional de la fuente. |
| `activo` | Activo al que corresponden las observaciones (por defecto la URL guardada). |

Ejemplo:

~~~toml
[[informes]]
herramienta = "httpx"
ruta = "httpx.txt"

[[revisiones]]
origen = 1
decision = { tipo = "confirmar", respaldo = 1, conclusion = "Falta el control en la respuesta revisada", impacto = "El informe documenta el control ausente", confianza = "Media", severidad = "Alta", correccion = { prioridad = "Alta", descripcion = "Aplicar el control y revisar la respuesta" } }

[[atribuciones]]
evidencia = 1
componente = "proxy_o_cdn"
~~~

Para descartar una hipótesis usa `tipo = "descartar"` con `motivo`. Valores de `confianza` y `prioridad`: `Baja`, `Media`, `Alta`; de `severidad`: `Critica`, `Alta`, `Media`, `Baja`, `Informativa`; de `componente`: `aplicacion_publica`, `proxy_o_cdn`, `servidor_de_origen`. En el modo `--manifest` las evidencias se numeran según el orden de las fuentes en el archivo (la primera fuente es `evidencia-1`); en el modo autónomo siguen el orden del catálogo. Verifica los IDs en la primera ejecución antes de escribir decisiones.

Formatos admitidos en importación: RDAP/WHOIS, Webanalyze JSON, dominios por línea (`subfinder`), httpx texto/JSONL, Naabu JSONL, XML de Nmap, Katana texto, Nuclei texto/JSONL, ffuf JSON, Gobuster, JSON de revisión de `http-head` y JSON de ZAP. Solo se aceptan las claves del catálogo actual.

## Pruebas y desarrollo

~~~sh
cargo test
cargo build --locked
~~~

La suite cubre ejecutables simulados (salida grande, timeout, cancelación, herramienta ausente, versión incompatible, argumentos redactados), respuestas HTTP locales y redirecciones fuera de alcance, validación de alcance y exclusiones, planificación autónoma con las 10 comprobaciones activas por defecto, integración Nmap simulada (parser del XML oficial con puertos abiertos, servicios, versiones y confianza; planificación opt-in y ejecución con ejecutable simulado), integración ZAP simulada (planes pasivo/activo, autenticación form/json/http y bearer/jwt, semillas, OpenAPI/GraphQL, presupuesto de tiempo, exclusiones, código de advertencia 2, informe ausente, parser y filtrado de instancias), persistencia de artefactos, modo de importación, resolución de herramientas empaquetadas, extracción y saneamiento de errores de OpenCode, generación de sesión y registro del resumen/consumo de OpenCode. También existe una prueba de humo real con ZAP ignorada por defecto: define `PENTSTS_ZAP_JAVA` y `PENTSTS_ZAP_JAR` y ejecuta `cargo test smoke_zap_real_pasivo_contra_servidor_local -- --ignored`. La distribución usa `cargo-dist` y GitHub Actions (`.github/workflows/release.yml`).

El empaquetado de herramientas se realiza en `.github/build-setup.yml` mediante `scripts/preparar_herramientas.py`: descarga versiones fijas con SHA256, extrae los binarios en `herramientas/bin`, copia las plantillas de `recursos/nuclei-templates` y la lista común, y `dist-workspace.toml` incluye esa carpeta en los archivos `.zip`/`.tar.xz` de cada target. Los targets actuales de release son `x86_64-pc-windows-msvc`, `x86_64-unknown-linux-gnu`, `x86_64-unknown-linux-musl`, `aarch64-unknown-linux-gnu`, `aarch64-unknown-linux-musl` y `x86_64-apple-darwin`; `aarch64-apple-darwin` está omitido temporalmente por falta de runner en GitHub Actions. Para regenerar la configuración de cargo-dist localmente usa `dist generate`.

**Alcance de la verificación:** la compilación, las pruebas unitarias y el flujo CLI se verificaron en local con ejecutables simulados y un servidor HTTP local. Las herramientas externas empaquetadas (httpx, Nuclei, Katana, Subfinder, ffuf, Gobuster, Webanalyze y Naabu) también se ejecutaron contra un objetivo autorizado durante la validación de las versiones 0.5.0-0.8.1, incluido el resumen de OpenCode con `opencode-go/deepseek-v4.1-flash` en 0.8.1. La integración ZAP 2.17.1 se verificó en modo pasivo contra un servidor local en 0.9.0 y con autenticación Bearer/JWT (cabecera `Authorization` verificada en todas las peticiones, alertas pasivas y activas en el informe) contra un servidor local en 0.9.3; en 0.9.3 también se ejecutó de extremo a extremo contra un objetivo autorizado con API JSON protegida por JWT, usando `semillas`, spider y `activeScan`, y en 0.9.4 se añadieron pruebas de conservación de la URL objetivo (incluida la barra final) y rechazo de esquemas o credenciales inválidas. Los modos activo, autenticación form/json/http, semillas, OpenAPI y GraphQL están cubiertos por pruebas con ZAP simulado y el flujo Bearer también se ejecutó de extremo a extremo contra ZAP 2.17.1 real. La integración Nmap se verificó en 0.10.0 con Nmap 7.92 real contra un servidor local autorizado: `pentsts run` ejecutó la herramienta con sus argumentos predeterminados, parseó el XML oficial y expuso servicios, productos, versiones y confianza de identificación como observaciones; el parser y el flujo también están cubiertos con fixture XML y ejecutable simulado, y el instalador completo de Windows descarga y verifica Nmap 7.92 portable.

## Organización del código

El proyecto usa un monolito modular con cuatro capas dentro de `src/`. `src/main.rs` conecta el ejecutable con la biblioteca `src/lib.rs`.

| Directorio | Responsabilidad |
| --- | --- |
| [`src/cli/`](src/cli/) | Argumentos de `config` y `run`, entrada oculta de credenciales y salida de terminal. |
| [`src/dominio/`](src/dominio/) | Alcance, identificadores, planes, estados, evidencias, hallazgos e informes serializados. |
| [`src/aplicacion/`](src/aplicacion/) | Configuración, planificación, revisión autónoma, importación, recolección, análisis, validación, síntesis y evaluación. |
| [`src/infraestructura/`](src/infraestructura/) | TOML, almacén de credenciales, procesos, persistencia, OpenCode y exportación de informes. |
| [`src/infraestructura/herramientas/`](src/infraestructura/herramientas/) | Catálogo, parsers, adaptadores por herramienta y preparación de operaciones CLI. |
| [`tests/integracion/`](tests/integracion/), [`tests/fixtures/`](tests/fixtures/) | Verificación del binario compilado y datos de ejemplo utilizados por las pruebas. |
| [`ejemplos/`](ejemplos/) | Configuración de herramientas y manifiesto de importación de ejemplo. |
| [`scripts/`](scripts/), `.github/`, `wix/` | Empaquetado de herramientas, instaladores y publicación con cargo-dist. |
| [`recursos/`](recursos/) | Plantillas de Nuclei y catálogo de tecnologías empaquetados. |

El dominio depende de sus tipos y bibliotecas de datos. La aplicación coordina las fases y utiliza los adaptadores de infraestructura. Los adaptadores concentran el acceso a red, procesos y archivos. Cada herramienta del catálogo tiene su definición y parser en su propio módulo.

~~~mermaid
flowchart LR
    CLI[CLI] --> APP[Aplicación]
    APP --> DOM[Dominio]
    APP --> INF[Infraestructura]
    INF --> DOM
    INF --> EXT[Herramientas, OpenCode y archivos]
~~~

Para personalizar las herramientas, copia `ejemplos/herramientas.toml` como `herramientas.toml` en tu directorio de trabajo. El manifiesto `ejemplos/informes.toml` referencia un fixture sintético de HTTPX para el activo `http://127.0.0.1:3000/inicio`.

## Uso responsable

`pentsts` ejecuta comprobaciones activas sobre la URL configurada. Úsalo únicamente sobre activos propios o para los que tengas autorización expresa. El alcance configurado debe reflejar esa autorización; los resultados de los escáneres quedan pendientes de validación y están pensados para revisión defensiva.

## Licencia

Este proyecto se distribuye bajo la licencia [MIT](LICENSE).
