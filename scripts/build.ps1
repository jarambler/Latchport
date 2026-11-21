[CmdletBinding()]
param([string]$Python = 'python', [ValidateSet('All','Desktop','Core')][string]$Part = 'All')
$ErrorActionPreference = 'Stop'
$project = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$desktop = Join-Path $project 'src/desktop'
if ($Part -in @('All','Desktop')) {
    $framework = Join-Path $env:WINDIR 'Microsoft.NET/Framework64/v4.0.30319'
    $references = @('System.dll','System.Core.dll','System.Xaml.dll','System.Web.Extensions.dll',
                    'System.Windows.Forms.dll','WPF/WindowsBase.dll','WPF/PresentationCore.dll','WPF/PresentationFramework.dll')
    $options = @('/nologo','/target:winexe','/platform:x64','/optimize+','/utf8output','/codepage:65001',
        "/out:$project/Latchport.exe", "/win32icon:$project/assets/latchport.ico",
        "/win32manifest:$desktop/app.manifest", "/resource:$desktop/Theme.xaml,Theme.xaml",
        "/resource:$desktop/Main.xaml,Main.xaml", "/resource:$desktop/Light.xaml,Light.xaml",
        "/resource:$desktop/Dark.xaml,Dark.xaml")
    $options += foreach ($reference in $references) { '/reference:' + (Join-Path $framework $reference) }
    $sources = (Get-ChildItem -LiteralPath $desktop -Filter '*.cs' -File).FullName
    & (Join-Path $framework 'csc.exe') @options @sources
    if ($LASTEXITCODE -ne 0) { throw "Desktop compilation failed ($LASTEXITCODE)." }
}
if ($Part -in @('All','Core')) {
    $tempRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
    $stage = Join-Path $tempRoot ('latchport-build-' + [guid]::NewGuid().ToString('N'))
    $null = New-Item -ItemType Directory -Path $stage
    $priorCache = $env:PYINSTALLER_CONFIG_DIR
    try {
        $env:PYINSTALLER_CONFIG_DIR = Join-Path $stage 'cache'
        & $Python -m PyInstaller --noconfirm --noupx --onedir --console --name 'Latchport.Core' --exclude-module tkinter --workpath (Join-Path $stage 'work') --distpath (Join-Path $stage 'dist') --specpath $stage (Join-Path $project 'src/core/engine.py')
        if ($LASTEXITCODE -ne 0) { throw "Transport packaging failed ($LASTEXITCODE)." }
        $lib = Join-Path $project 'lib'
        $null = New-Item -ItemType Directory -Path $lib -Force
        Get-ChildItem -LiteralPath (Join-Path $stage 'dist/Latchport.Core') -Force | Copy-Item -Destination $lib -Recurse -Force
    } finally {
        $env:PYINSTALLER_CONFIG_DIR = $priorCache
        $actual = (Resolve-Path -LiteralPath $stage).Path
        if ([IO.Path]::GetDirectoryName($actual) -eq $tempRoot.TrimEnd('\') -and
            [IO.Path]::GetFileName($actual) -match '^latchport-build-[a-f0-9]{32}$') {
            Remove-Item -LiteralPath $actual -Recurse -Force
        }
    }
}
