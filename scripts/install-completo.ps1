param(
    [string]$Version = "latest",
    [string]$InstallDir = ""
)

$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($InstallDir)) {
    if (-not [string]::IsNullOrWhiteSpace($env:PENTSTS_INSTALL_DIR)) {
        $InstallDir = $env:PENTSTS_INSTALL_DIR
    } elseif (-not [string]::IsNullOrWhiteSpace($env:PENTSTS_UNMANAGED_INSTALL)) {
        $InstallDir = $env:PENTSTS_UNMANAGED_INSTALL
    } else {
        $InstallDir = Join-Path $env:LOCALAPPDATA "pentsts\app"
    }
}

$InstallRoot = Split-Path -Parent $InstallDir
$JreDir = Join-Path $InstallRoot "jre"
$ZapDir = Join-Path $InstallRoot "zap"
$NmapDir = Join-Path $InstallRoot "nmap"
$ZapVersion = "2.17.1"
$ZapSize = 304366443
$NmapVersion = "7.92"
$NmapSize = 22892266
$JreSha256 = "739d8f2fd286dc2736d55cc8c9260980baefd275ad48cda242335bb0f08e0795"
$NmapSha256 = "b54c54d4b478cad19567a504c7c6b7230dfd80acd881dc2e9015a628a3efa71e"
$JreUrl = "https://github.com/adoptium/temurin17-binaries/releases/download/jdk-17.0.21.1%2B2/OpenJDK17U-jre_x64_windows_hotspot_17.0.21.1_2.zip"
$ZapUrl = "https://github.com/zaproxy/zaproxy/releases/download/v$ZapVersion/ZAP_${ZapVersion}_Crossplatform.zip"
$NmapUrl = "https://nmap.org/dist/nmap-$NmapVersion-win32.zip"

$base = if ($Version -eq "latest") {
    "https://github.com/hnslmejia-sudo/pentsts/releases/latest/download"
} else {
    "https://github.com/hnslmejia-sudo/pentsts/releases/download/$Version"
}
$zipName = "pentsts-x86_64-pc-windows-msvc.zip"
$tmp = Join-Path $env:TEMP ("pentsts-install-" + [guid]::NewGuid().ToString("N"))

function Descargar-ConReintentos {
    param([string]$Url, [string]$Destino)
    $curl = Get-Command curl.exe -ErrorAction SilentlyContinue
    if ($null -ne $curl) {
        $ultimoCodigo = 1
        for ($intento = 1; $intento -le 6; $intento++) {
            $argumentos = @(
                "--fail", "--location", "--silent", "--show-error",
                "--connect-timeout", "30", "--speed-time", "60", "--speed-limit", "1024",
                "--output", $Destino, $Url
            )
            if (Test-Path -LiteralPath $Destino) {
                $argumentos = @("--continue-at", "-") + $argumentos
            }
            & $curl.Source @argumentos 2>$null
            $ultimoCodigo = $LASTEXITCODE
            if ($ultimoCodigo -eq 0) { return }
            if ($ultimoCodigo -eq 33) {
                # El archivo parcial no se puede reanudar; reiniciar la descarga.
                Remove-Item -Force -LiteralPath $Destino -ErrorAction SilentlyContinue
            }
            if ($intento -lt 6) { Start-Sleep -Seconds ([Math]::Min(10, $intento * 2)) }
        }
        throw "No se pudo descargar $Url tras 6 intentos (curl codigo $ultimoCodigo)."
    }
    $ultimoError = $null
    for ($intento = 1; $intento -le 4; $intento++) {
        try {
            Invoke-WebRequest -UseBasicParsing -Uri $Url -OutFile $Destino -TimeoutSec 600 -ErrorAction Stop
            return
        } catch {
            $ultimoError = $_
            if ($intento -lt 4) { Start-Sleep -Seconds ($intento * 2) }
        }
    }
    throw "No se pudo descargar $Url tras 4 intentos: $ultimoError"
}

function Extraer-Zip {
    param([string]$Zip, [string]$Destino)
    if (Test-Path -LiteralPath $Destino) {
        Remove-Item -Recurse -Force -LiteralPath $Destino
    }
    $extraido = $false
    try {
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        [System.IO.Compression.ZipFile]::ExtractToDirectory($Zip, $Destino)
        $extraido = $true
    } catch {
        $extraido = $false
    }
    if (-not $extraido) {
        if (Test-Path -LiteralPath $Destino) {
            Remove-Item -Recurse -Force -LiteralPath $Destino
        }
        New-Item -ItemType Directory -Force -Path $Destino | Out-Null
        & tar.exe -xf $Zip -C $Destino
        if ($LASTEXITCODE -ne 0) {
            throw "No se pudo extraer $Zip."
        }
    }
}

function Hash-Sha256 {
    param([string]$Ruta)
    (Get-FileHash -LiteralPath $Ruta -Algorithm SHA256).Hash.ToLowerInvariant()
}

try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    New-Item -ItemType Directory -Force -Path $tmp | Out-Null

    $zipPath = Join-Path $tmp $zipName
    $shaPath = Join-Path $tmp "$zipName.sha256"
    Write-Host "Descargando pentsts $Version (con herramientas incluidas)..."
    Descargar-ConReintentos -Url "$base/$zipName" -Destino $zipPath
    Descargar-ConReintentos -Url "$base/$zipName.sha256" -Destino $shaPath

    $expected = ((Get-Content -LiteralPath $shaPath -Raw).Trim() -split '\s+')[0].ToLowerInvariant()
    $actual = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($expected -ne $actual) {
        throw "La verificacion SHA256 del paquete fallo."
    }

    $extract = Join-Path $tmp "extract"
    Extraer-Zip -Zip $zipPath -Destino $extract
    $exe = Get-ChildItem -Path $extract -Recurse -Filter "pentsts.exe" | Select-Object -First 1
    if ($null -eq $exe) {
        throw "El paquete no contiene pentsts.exe."
    }
    $origen = $exe.DirectoryName
    if (-not (Test-Path -LiteralPath (Join-Path $origen "herramientas\bin") -PathType Container)) {
        throw "El paquete no contiene la carpeta herramientas\bin."
    }

    Write-Host "Descargando Java 17 portable..."
    $jreZip = Join-Path $tmp "jre.zip"
    Descargar-ConReintentos -Url $JreUrl -Destino $jreZip
    if ((Hash-Sha256 $jreZip) -ne $JreSha256) {
        throw "La verificacion SHA256 de Java 17 fallo."
    }
    $jreExtract = Join-Path $tmp "jre"
    Extraer-Zip -Zip $jreZip -Destino $jreExtract
    $javaExe = Get-ChildItem -Path $jreExtract -Recurse -Filter "java.exe" | Select-Object -First 1
    if ($null -eq $javaExe) {
        throw "El paquete de Java no contiene java.exe."
    }
    $origenJre = Split-Path -Parent (Split-Path -Parent $javaExe.FullName)

    Write-Host "Descargando OWASP ZAP $ZapVersion..."
    $zapZip = Join-Path $tmp "zap.zip"
    Descargar-ConReintentos -Url $ZapUrl -Destino $zapZip
    if ((Get-Item -LiteralPath $zapZip).Length -ne $ZapSize) {
        throw "El paquete de ZAP esta incompleto o tiene un tamano inesperado."
    }
    $zapExtract = Join-Path $tmp "zap"
    Extraer-Zip -Zip $zapZip -Destino $zapExtract
    $zapJar = Get-ChildItem -Path $zapExtract -Recurse -Filter "zap-*.jar" | Select-Object -First 1
    if ($null -eq $zapJar) {
        throw "El paquete de ZAP no contiene zap-*.jar."
    }
    $origenZap = $zapJar.DirectoryName
    if (-not (Test-Path -LiteralPath (Join-Path $origenZap "plugin") -PathType Container)) {
        throw "El paquete de ZAP no contiene la carpeta plugin."
    }

    Write-Host "Descargando Nmap $NmapVersion portable..."
    $nmapZip = Join-Path $tmp "nmap.zip"
    Descargar-ConReintentos -Url $NmapUrl -Destino $nmapZip
    if ((Get-Item -LiteralPath $nmapZip).Length -ne $NmapSize) {
        throw "El paquete de Nmap esta incompleto o tiene un tamano inesperado."
    }
    if ((Hash-Sha256 $nmapZip) -ne $NmapSha256) {
        throw "La verificacion SHA256 de Nmap fallo."
    }
    $nmapExtract = Join-Path $tmp "nmap"
    Extraer-Zip -Zip $nmapZip -Destino $nmapExtract
    $nmapExe = Get-ChildItem -Path $nmapExtract -Recurse -Filter "nmap.exe" | Select-Object -First 1
    if ($null -eq $nmapExe) {
        throw "El paquete de Nmap no contiene nmap.exe."
    }
    $origenNmap = $nmapExe.DirectoryName
    foreach ($requerido in @("nmap-service-probes", "nmap-services", "nmap-payloads")) {
        if (-not (Test-Path -LiteralPath (Join-Path $origenNmap $requerido) -PathType Leaf)) {
            throw "El paquete de Nmap no contiene $requerido."
        }
    }

    $padre = Split-Path -Parent $InstallDir
    if (-not (Test-Path -LiteralPath $padre)) {
        New-Item -ItemType Directory -Force -Path $padre | Out-Null
    }
    foreach ($viejo in @($InstallDir, $JreDir, $ZapDir, $NmapDir)) {
        if (Test-Path -LiteralPath $viejo) {
            Remove-Item -Recurse -Force -LiteralPath $viejo
        }
    }
    Copy-Item -Recurse -Force -LiteralPath $origen -Destination $InstallDir
    Copy-Item -Recurse -Force -LiteralPath $origenJre -Destination $JreDir
    Copy-Item -Recurse -Force -LiteralPath $origenZap -Destination $ZapDir
    Copy-Item -Recurse -Force -LiteralPath $origenNmap -Destination $NmapDir

    $configDir = Join-Path $env:APPDATA "pentsts"
    New-Item -ItemType Directory -Force -Path $configDir | Out-Null
    $herramientasToml = Join-Path $configDir "herramientas.toml"
    if (Test-Path -LiteralPath $herramientasToml) {
        Copy-Item -LiteralPath $herramientasToml -Destination ($herramientasToml + ".bak") -Force
    }
    $javaToml = ((Join-Path $JreDir "bin\java.exe") -replace "\\", "/")
    $jarToml = ((Join-Path $ZapDir $zapJar.Name) -replace "\\", "/")
    $nmapToml = ((Join-Path $NmapDir "nmap.exe") -replace "\\", "/")
    $config = @"
# Configuracion portable de pentsts con OWASP ZAP y Nmap habilitados.
[ajustes]
concurrencia = 1
pausa_entre_operaciones_ms = 250

[herramientas."zap"]
habilitada = true
ruta = "$javaToml"
modo = "pasivo"
argumentos = [
  "-jar", "$jarToml",
  "-cmd", "-silent", "-dir", "{zap_home}", "-autorun", "{zap_plan}"
]
argumentos_version = [
  "-jar", "$jarToml",
  "-version"
]
timeout_segundos = 600
limite_salida_bytes = 1048576

[herramientas."nmap"]
habilitada = true
ruta = "$nmapToml"
argumentos = ["-sT", "-sV", "--version-light", "-Pn", "-n", "--top-ports", "100", "-T3", "--host-timeout", "240s", "-oX", "-", "{host}"]
timeout_segundos = 300
limite_salida_bytes = 1048576

# Para modo activo cambia modo = "pasivo" por modo = "activo".
# URLs semilla opcionales dentro del alcance (utiles para APIs JSON sin enlaces):
# semillas = ["https://ejemplo.test/api/v2/items"]
# Autenticacion opcional (secretos por variables de entorno):
# [herramientas."zap".autenticacion]
# tipo = "bearer" # bearer (alias jwt) | form | json | http
# token_env = "PENTSTS_ZAP_TOKEN"
#
# [herramientas."zap".autenticacion]
# tipo = "form"
# login_page_url = "https://ejemplo.test/login"
# login_request_url = "https://ejemplo.test/login"
# cuerpo_login = "username={usuario}&password={password}"
# usuario_env = "PENTSTS_ZAP_USER"
# password_env = "PENTSTS_ZAP_PASS"
#
# OpenAPI y GraphQL opcionales:
# [herramientas."zap".openapi]
# archivo = "openapi.json"
# max_mensajes = 100
#
# [herramientas."zap".graphql]
# endpoint = "https://ejemplo.test/graphql"
# max_mensajes = 100
# max_query_depth = 3
# max_args_depth = 2
"@
    [System.IO.File]::WriteAllText($herramientasToml, $config, (New-Object System.Text.UTF8Encoding($false)))

    $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $partes = @()
    if (-not [string]::IsNullOrWhiteSpace($userPath)) {
        $partes = $userPath -split ';' | Where-Object { $_ -ne "" }
    }
    if ($partes -notcontains $InstallDir) {
        $nuevo = (@($InstallDir) + $partes) -join ';'
        [Environment]::SetEnvironmentVariable("Path", $nuevo, "User")
        $env:Path = "$InstallDir;$env:Path"
    }

    Write-Host ""
    Write-Host "Instalado en: $InstallDir"
    Write-Host "Herramientas: $(Join-Path $InstallDir 'herramientas\bin')"
    Write-Host "Java portable: $(Join-Path $JreDir 'bin\java.exe')"
    Write-Host "ZAP portable: $(Join-Path $ZapDir $zapJar.Name)"
    Write-Host "Nmap portable: $(Join-Path $NmapDir 'nmap.exe')"
    Write-Host "Configuracion: $herramientasToml"
    & (Join-Path $InstallDir "pentsts.exe") --version
    Write-Host "Abre una terminal nueva y ejecuta: pentsts --version"
} finally {
    if (Test-Path -LiteralPath $tmp) {
        Remove-Item -Recurse -Force -LiteralPath $tmp -ErrorAction SilentlyContinue
    }
}
