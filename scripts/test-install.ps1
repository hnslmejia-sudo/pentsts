#requires -Version 5.1
$ErrorActionPreference = 'Stop'
$instalador = Join-Path $PSScriptRoot 'install.ps1'
$directorio = Join-Path ([IO.Path]::GetTempPath()) ('pentsts-test-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $directorio | Out-Null
$env:PENTSTS_TEST_MARKER = Join-Path $directorio 'ejecutado.txt'

# Simula la descarga para comprobar el transporte y los fallos sin depender de GitHub.
function Invoke-WebRequest {
    param([switch]$UseBasicParsing, $Uri, $OutFile, $ErrorAction)
    switch ($env:PENTSTS_TEST_CASE) {
        'fallo' { throw 'Descarga fallida de prueba' }
        'vacio' { [IO.File]::WriteAllText($OutFile, '') }
        'invalido' { [IO.File]::WriteAllText($OutFile, '<#') }
        'codigo' { [IO.File]::WriteAllText($OutFile, 'exit 23') }
        'valido' {
            [IO.File]::WriteAllText($OutFile, @'
<#
Comentario de varias lineas que debe llegar completo al interprete.
#>
[IO.File]::WriteAllText($env:PENTSTS_TEST_MARKER, 'ok')
exit 0
'@)
        }
    }
}

try {
    foreach ($env:PENTSTS_TEST_CASE in @('fallo', 'vacio', 'invalido', 'codigo')) {
        $rechazado = $false
        try { & $instalador } catch { $rechazado = $true }
        if (!$rechazado) { throw "Se acepto el caso $env:PENTSTS_TEST_CASE" }
        if (Test-Path $env:PENTSTS_TEST_MARKER) { throw 'Se ejecuto una descarga fallida' }
    }
    $env:PENTSTS_TEST_CASE = 'valido'
    & $instalador
    if ((Get-Content $env:PENTSTS_TEST_MARKER) -ne 'ok') { throw 'No se ejecuto el archivo completo' }
    Write-Host 'Cinco pruebas de instalacion completadas.'
}
finally {
    if (Test-Path $env:PENTSTS_TEST_MARKER) { Remove-Item -LiteralPath $env:PENTSTS_TEST_MARKER }
    Remove-Item -LiteralPath $directorio
    Remove-Item Env:PENTSTS_TEST_MARKER
    Remove-Item Env:PENTSTS_TEST_CASE -ErrorAction SilentlyContinue
}
