#requires -Version 5.1
<#
.SYNOPSIS
Instala la ultima version publicada de pentsts para Windows.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$directorio = Join-Path ([IO.Path]::GetTempPath()) ('pentsts-install-' + [guid]::NewGuid().ToString('N'))
$archivo = Join-Path $directorio 'pentsts-installer.ps1'

try {
    New-Item -ItemType Directory -Path $directorio | Out-Null
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    Invoke-WebRequest -UseBasicParsing -Uri 'https://github.com/hnslmejia-sudo/pentsts/releases/latest/download/pentsts-installer.ps1' -OutFile $archivo -ErrorAction Stop
    if ((Get-Item -LiteralPath $archivo).Length -eq 0) {
        throw 'La descarga del instalador esta vacia.'
    }
    $tokens = $null
    $errores = $null
    [System.Management.Automation.Language.Parser]::ParseFile($archivo, [ref]$tokens, [ref]$errores) | Out-Null
    if ($errores.Count -gt 0) {
        throw 'La descarga contiene un instalador PowerShell invalido.'
    }
    & "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File $archivo
    if ($LASTEXITCODE -ne 0) {
        throw "El instalador termino con el codigo $LASTEXITCODE."
    }
    Write-Host 'Instalacion terminada. Abre una terminal nueva y ejecuta pentsts --version.'
}
finally {
    # Solo se eliminan los archivos temporales creados por esta ejecucion.
    if (Test-Path -LiteralPath $archivo) { Remove-Item -LiteralPath $archivo -Force }
    if (Test-Path -LiteralPath $directorio) { Remove-Item -LiteralPath $directorio -Force }
}
