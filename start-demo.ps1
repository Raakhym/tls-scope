$ErrorActionPreference = "Stop"
$ProjectRoot = $PSScriptRoot

$PythonCommand = Get-Command python -ErrorAction SilentlyContinue
if (-not $PythonCommand) {
    $PythonCommand = Get-Command py -ErrorAction SilentlyContinue
}
if (-not $PythonCommand) {
    throw "Python 3.10+ не найден. Установите Python и добавьте его в PATH."
}

Set-Location -LiteralPath $ProjectRoot
if ($PythonCommand.Name -eq "py.exe" -or $PythonCommand.Name -eq "py") {
    & $PythonCommand.Source -3 -m tls_analyzer --demo
} else {
    & $PythonCommand.Source -m tls_analyzer --demo
}
