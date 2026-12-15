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

try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    New-Item -ItemType Directory -Force -Path $tmp | Out-Null

    $zipPath = Join-Path $tmp $zipName
    $shaPath = Join-Path $tmp "$zipName.sha256"
    Write-Host "Descargando pentsts $Version (con herramientas incluidas)..."
    Invoke-WebRequest -UseBasicParsing -Uri "$base/$zipName" -OutFile $zipPath
    Invoke-WebRequest -UseBasicParsing -Uri "$base/$zipName.sha256" -OutFile $shaPath

    $expected = ((Get-Content $shaPath -Raw).Trim() -split '\s+')[0].ToLowerInvariant()
    $actual = (Get-FileHash -Path $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($expected -ne $actual) {
        throw "La verificacion SHA256 del paquete fallo."
    }

    $extract = Join-Path $tmp "extract"
    Expand-Archive -Path $zipPath -DestinationPath $extract -Force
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
