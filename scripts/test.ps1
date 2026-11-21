[CmdletBinding()]
param([string]$Python='python',[switch]$Desktop,[string]$EvidenceDirectory)
$ErrorActionPreference='Stop'
$project=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$previous=$env:PYTHONPATH
try {
    $env:PYTHONPATH=Join-Path $project 'src/core'
    $env:PYTHONUTF8='1'
    & $Python -B -u -m unittest discover -v -s (Join-Path $project 'tests')
    if($LASTEXITCODE -ne 0){exit $LASTEXITCODE}
} finally {$env:PYTHONPATH=$previous}
if($Desktop) {
    $argsForTest=@('-NoProfile','-STA','-ExecutionPolicy','Bypass','-File',(Join-Path $project 'tests/desktop.ps1'))
    if($EvidenceDirectory){$argsForTest+=@('-EvidenceDirectory',$EvidenceDirectory)}
    & "$env:SystemRoot/System32/WindowsPowerShell/v1.0/powershell.exe" @argsForTest
    exit $LASTEXITCODE
}
