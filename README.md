# pentsts

Con una URL configurada, `pentsts run` hace una petición HTTP HEAD a esa URL. Comprueba primero los dominios, rutas y exclusiones del plan. Registra el estado HTTP y, para HTTPS, la presencia de la cabecera HSTS. El cliente espera hasta diez segundos, no sigue redirecciones y no lee el cuerpo. Un fallo de conexión queda registrado en un informe parcial. Esta comprobación usa el cliente HTTP incluido en el binario.

## Instalación

### Binarios precompilados (recomendado)

No necesitas instalar Rust ni compiladores. Descarga el binario de la última versión publicada en [Releases](https://github.com/hnslmejia-sudo/pentsts/releases/latest):

- **Windows x64, PowerShell 5.1 o posterior.** Descarga `pentsts-x86_64-pc-windows-msvc.msi` desde Releases y ejecútalo, o pega este bloque completo en PowerShell.

  ~~~powershell
  & {
      $ErrorActionPreference = 'Stop'
      $instalador = Join-Path $env:TEMP ('pentsts-' + [guid]::NewGuid().ToString('N') + '.ps1')
      try {
          [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
          Invoke-WebRequest -UseBasicParsing -Uri 'https://github.com/hnslmejia-sudo/pentsts/releases/latest/download/pentsts-installer.ps1' -OutFile $instalador -ErrorAction Stop
          powershell.exe -NoProfile -ExecutionPolicy Bypass -File $instalador
          if ($LASTEXITCODE -ne 0) { throw "La instalacion fallo con codigo $LASTEXITCODE." }
      }
      finally {
          if (Test-Path -LiteralPath $instalador) { Remove-Item -LiteralPath $instalador }
      }
  }
  ~~~

- **Linux y macOS:** usa el instalador:

  ~~~sh
  curl --proto '=https' --tlsv1.2 -LsSf https://github.com/hnslmejia-sudo/pentsts/releases/latest/download/pentsts-installer.sh | sh
  ~~~

Comprueba la instalación con `pentsts --version` y `pentsts --help`. Si PowerShell no encuentra `pentsts` después de instalarlo, abre una terminal nueva o comprueba que el directorio de instalación esté en `PATH` (en Windows suele ser `%USERPROFILE%\.cargo\bin`).

El bloque descarga el archivo completo y lo ejecuta con `-File`. Si la descarga falla, termina con ese error. Cada intento usa un archivo temporal independiente.

Si ya clonaste el repositorio, también puedes instalar la última versión publicada mediante el script incluido.

~~~powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\install.ps1
~~~

El script comprueba que la descarga tenga contenido y sintaxis válida, y propaga los errores del instalador. El flujo [Instalacion Windows](.github/workflows/install-windows.yml) comprueba esos casos en PowerShell 5.1 e instala la versión publicada en un directorio temporal para verificar `--version` y `--help`.

Los instaladores descargan la última versión de Releases. Para probar cambios de `main` pendientes de publicación, compila desde el código fuente.

### Desde el código fuente

Instala Rust estable con Cargo, abre una terminal en la carpeta del proyecto que contiene `Cargo.toml` y compila. La compilación y el flujo local se verificaron en Windows. [Instalación oficial de Rust](https://rust-lang.org/tools/install/)

~~~powershell
cargo install --path . --locked
pentsts --version
pentsts --help
~~~

Para compilar y ejecutar desde la copia de trabajo, usa `cargo run --locked -- --help`.
[Comando cargo install](https://doc.rust-lang.org/cargo/commands/cargo-install.html)

## Primera revisión

Con un servicio propio escuchando en la URL indicada, ejecuta:

~~~sh
pentsts config target http://127.0.0.1:3000
pentsts run
~~~

La evidencia se guarda en el JSON de la ejecución. Una cabecera HSTS ausente en una respuesta HTTPS queda pendiente de revisión. Para revisar archivos obtenidos previamente usa `pentsts run --manifest informes.toml`.

## Comandos

| Comando | Qué hace |
| --- | --- |
| `pentsts config target <url>` | Guarda una URL HTTP o HTTPS y establece como alcance inicial su host exacto y la ruta raíz `/`. |
| `pentsts config model <modelo> --variant <variante>` | Solicita la clave mediante entrada oculta en la terminal, consulta el catálogo de OpenCode Console y valida la selección antes de guardarla. Acepta `proveedor/modelo` o solo el ID para el proveedor `opencode`. Usa `--variant default` para la configuración predeterminada del modelo. |
| `pentsts run` | Carga el objetivo guardado, consulta la URL mediante HEAD, presenta el resultado y guarda la ejecución. |
| `pentsts run --manifest <archivo.toml> --max-muestra <n>` | Selecciona otro manifiesto y limita los extractos incluidos en el resumen de cada fuente. El valor predeterminado es `5`. Con `0`, los informes que contienen observaciones conservan el conteo y el análisis registra que falta el extracto. |

El TOML guarda el modelo y la variante. La clave se conserva en el almacén de credenciales del sistema. La revisión local solo requiere configurar el objetivo. El adaptador de OpenCode admite Chat Completions y Responses para resumir observaciones. Si hay un modelo configurado y evidencias, `run` envía sus identificadores y observaciones a OpenCode para generar un resumen complementario. Si falla, conserva la evaluación local y registra la limitación. [Catálogo de OpenCode Console](https://opencode.ai/docs/console/api/models) · [API de inferencia](https://opencode.ai/docs/console/api/inference)

## Manifiesto de informes

Para el modo `--manifest`, agrega una sección `[[informes]]` por cada fuente local.

| Campo | Uso |
| --- | --- |
| `herramienta` | Clave del catálogo de importación. |
| `ruta` | Ruta absoluta o relativa a la carpeta donde está el manifiesto. |
| `referencia` | Identificador opcional de la fuente. Si se omite, se usa el valor de `ruta`. Si repites una referencia, debe apuntar al mismo archivo. |
| `activo` | Activo al que corresponden las observaciones. Por defecto se usa la URL guardada. Para informes de registro de dominios o de Nmap, indica el dominio o la IP que aparece en el informe y verifica que esté dentro del alcance. |

La validación deja pendientes las hipótesis que carecen de una decisión del analista. Puedes añadir secciones `[[revisiones]]` para confirmar con evidencia de respaldo o descartar con un motivo. Las secciones `[[atribuciones]]` vinculan evidencias con un componente del despliegue.

Este ejemplo supone que la tarea de importación `2` produjo la evidencia `2`. Cada tarea de recolección usa su número como identificador de evidencia. Las recolecciones se ordenan según el catálogo, por lo que conviene verificar los IDs del plan antes de asociar una decisión.

~~~toml
[[revisiones]]
origen = 2
decision = { tipo = "confirmar", respaldo = 2, conclusion = "Falta el control en la respuesta revisada", impacto = "El informe documenta el control ausente", confianza = "Media", correccion = { prioridad = "Alta", descripcion = "Aplicar el control y revisar la respuesta" } }

[[atribuciones]]
evidencia = 2
componente = "proxy_o_cdn"
~~~

Para descartar una hipótesis, usa una decisión con `tipo = "descartar"` y `motivo`. Los valores de `componente` son `aplicacion_publica`, `proxy_o_cdn` y `servidor_de_origen`. Para `confianza` y `prioridad` se aceptan `Baja`, `Media` y `Alta`.

## Catálogo de importación

| Clave | Entrada admitida |
| --- | --- |
| `whois-rdap` | JSON de RDAP con `ldhName` o texto de WHOIS con un campo `Domain Name`. |
| `wappalyzer` | JSON con una lista de sitios y sus tecnologías. |
| `whatweb` | JSON de revisión manual. |
| `subfinder`, `amass` | Texto con un dominio por línea. |
| `httpx` | Texto con URL y código HTTP entre corchetes, o JSONL con `url` y `status_code`. |
| `nmap` | Archivo `.gnmap` terminado o JSON de revisión manual. El resumen de `.gnmap` incluye el estado informado y el conteo de puertos abiertos. |
| `testssl.sh` | JSON de revisión manual. |
| `katana` | Texto con una URL por línea o JSON de revisión manual. El resumen del texto incluye el conteo de rutas únicas. |
| `burp-community` | JSON de revisión manual. |
| `zap-pasivo` | Informe JSON tradicional de ZAP. |
| `nikto` | JSON de revisión manual. |
| `nuclei` | Resultado en texto o JSONL. |
| `ffuf` | JSON de resultados. |
| `gobuster` | JSON de revisión manual. |
| `zap-activo` | Informe JSON tradicional de ZAP generado fuera de `pentsts`. |
| `burp-repeater`, `sqlmap`, `metasploit`, `cvss` | JSON de revisión manual. En `cvss` puedes registrar una puntuación calculada externamente. |
| `dradis`, `pwndoc` | Destinos previstos para informes. La exportación queda pendiente. |

El JSON de revisión manual contiene la clave de la herramienta y las observaciones redactadas por el analista.

~~~json
{
  "herramienta": "testssl.sh",
  "observaciones": [
    {
      "activo": "https://ejemplo.invalid/",
      "resumen": "El analista revisó la configuración TLS del servicio."
    }
  ]
}
~~~

## Flujo e informe final

~~~mermaid
flowchart LR
    A[URL o manifiesto y alcance] --> B[Planificación]
    B --> C[Recolección, análisis, validación y síntesis]
    C --> D[Evaluación y guardado del informe]
~~~

1. **Planificación.** El planificador comprueba el alcance y las exclusiones, asigna una tarea a cada fuente y registra las dependencias.
2. **Cadena de agentes.** Recolección consulta la URL mediante HEAD o lee los informes del manifiesto, según el modo elegido. Análisis formula hipótesis a partir de las observaciones disponibles. Validación aplica las decisiones con respaldo y síntesis reúne hallazgos equivalentes, sus referencias y las correcciones. El orquestador guarda el avance antes y después de cada tarea. Si falta un archivo o es ilegible, registra la causa y continúa con las fuentes disponibles.
3. **Evaluación.** El evaluador comprueba las referencias, ordena las correcciones y presenta la cobertura. La atribución a un componente necesita evidencia documentada. Si la evidencia solo respalda una atribución al proxy, el informe deja indeterminada la exposición del servidor de origen.

En Windows, la configuración se guarda en `%APPDATA%\pentsts\config.toml` y cada ejecución en `%LOCALAPPDATA%\pentsts\ejecuciones\ejecucion-<id>.json`. El JSON conserva el plan, el estado de las tareas, las evidencias, los hallazgos y el informe. La terminal muestra el informe en texto. [Directorios de usuario en Windows](https://docs.rs/directories/latest/directories/struct.BaseDirs.html)

`run` devuelve el código `0` si logra generar y guardar el informe, incluso si es parcial. Para verificar la cobertura en una automatización, consulta `informe.parcial` en el JSON. Los errores de ejecución devuelven `1` y los errores de argumentos, `2`. Ante un cierre abrupto, se conserva el último avance guardado.

## Organización del código

| Archivos | Responsabilidad |
| --- | --- |
| [Cargo.toml](Cargo.toml), [main.rs](main.rs), [cli.rs](cli.rs) | Manifiesto del paquete, punto de entrada y comandos. |
| [config.rs](config.rs), [dominio.rs](dominio.rs), [almacenamiento.rs](almacenamiento.rs) | Configuración, tipos compartidos y persistencia de ejecuciones. |
| [planificador.rs](planificador.rs), [orquestador.rs](orquestador.rs) | Plan de revisión, dependencias y coordinación de las tres fases. |
| [herramientas.rs](herramientas.rs), [agentes.rs](agentes.rs) | Importación de evidencia, análisis, validación y síntesis. |
| [opencode.rs](opencode.rs), [evaluacion.rs](evaluacion.rs) | Adaptador de modelos y generación del informe. |

## Uso responsable

`pentsts` analiza informes locales y no lanza escaneos por sí mismo. Úsalo únicamente sobre activos propios o para los que tengas autorización expresa. El alcance configurado debe reflejar esa autorización.

## Licencia

Este proyecto se distribuye bajo la licencia [MIT](LICENSE).
