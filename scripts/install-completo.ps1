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
            & $curl.Source --fail --location --silent --show-error --connect-timeout 30 --speed-time 60 --speed-limit 1024 --continue-at - --output $Destino $Url 2>$null
            $ultimoCodigo = $LASTEXITCODE
            if ($ultimoCodigo -eq 0) { return }
            if ($ultimoCodigo -eq 33) {
                # El archivo parcial no se puede reanudar; reiniciar la descarga.
                Remove-Item -Force $Destino -ErrorAction SilentlyContinue
            }
            if ($intento -lt 6) { Start-Sleep -Seconds ([Math]::Min(10, $intento * 2)) }
        }
        throw "No se pudo descargar $Url tras 6 intentos (curl codigo $ultimoCodigo)."
    }
    $ultimoError = $null
    for ($intento = 1; $intento -le 4; $intento++) {
        try {
            Invoke-WebRequest -UseBasicParsing -Uri $Url -OutFile $Destino -TimeoutSec 300 -ErrorAction Stop
            return
        } catch {
            $ultimoError = $_
            if ($intento -lt 4) { Start-Sleep -Seconds ($intento * 2) }
        }
    }
    throw "No se pudo descargar $Url tras 4 intentos: $ultimoError"
}

try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    New-Item -ItemType Directory -Force -Path $tmp | Out-Null

    $zipPath = Join-Path $tmp $zipName
    $shaPath = Join-Path $tmp "$zipName.sha256"
    Write-Host "Descargando pentsts $Version (con herramientas incluidas)..."
    Descargar-ConReintentos -Url "$base/$zipName" -Destino $zipPath
    Descargar-ConReintentos -Url "$base/$zipName.sha256" -Destino $shaPath

    $expected = ((Get-Content $shaPath -Raw).Trim() -split '\s+')[0].ToLowerInvariant()
    $actual = (Get-FileHash -Path $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($expected -ne $actual) {
        throw "La verificacion SHA256 del paquete fallo."
    }

    $extract = Join-Path $tmp "extract"
    if (Test-Path $extract) { Remove-Item -Recurse -Force $extract }
    # Expand-Archive de PowerShell 5.1 falla con algunas entradas de directorio
    # generadas por zip; ZipFile y tar.exe manejan el archivo de forma estable.
    $extraido = $false
    try {
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        [System.IO.Compression.ZipFile]::ExtractToDirectory($zipPath, $extract)
        $extraido = $true
    } catch {
        $extraido = $false
    }
    if (-not $extraido) {
        if (-not (Test-Path $extract)) { New-Item -ItemType Directory -Force -Path $extract | Out-Null }
        & tar.exe -xf $zipPath -C $extract
        if ($LASTEXITCODE -ne 0) {
            throw "No se pudo extraer el paquete descargado."
        }
    }
    $exe = Get-ChildItem -Path $extract -Recurse -Filter "pentsts.exe" | Select-Object -First 1
    if ($null -eq $exe) {
        throw "El paquete no contiene pentsts.exe."
    }
    $origen = $exe.DirectoryName
    if (-not (Test-Path (Join-Path $origen "herramientas\bin"))) {
        throw "El paquete no contiene la carpeta herramientas\bin."
    }

    $padre = Split-Path -Parent $InstallDir
    if (-not (Test-Path $padre)) {
        New-Item -ItemType Directory -Force -Path $padre | Out-Null
    }
    if (Test-Path $InstallDir) {
        Remove-Item -Recurse -Force $InstallDir
    }
    Copy-Item -Recurse -Force $origen $InstallDir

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
    Write-Host "Abre una terminal nueva y ejecuta: pentsts --version"
} finally {
    if (Test-Path $tmp) {
        Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
    }
}
