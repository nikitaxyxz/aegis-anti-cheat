# build.ps1 - build every Aegis artifact.
#
#   .\scripts\build.ps1              Release, user-mode + driver if the WDK is found
#   .\scripts\build.ps1 -SkipDriver  user-mode only
#   .\scripts\build.ps1 -Clean
#
# Artifacts land in build\dist. Nothing is installed by this script.

param(
    [switch]$Clean,
    [switch]$SkipDriver,
    [ValidateSet('Debug', 'Release')]
    [string]$Configuration = 'Release'
)

$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$build = Join-Path $root 'build'
$dist = Join-Path $build 'dist'

if ($Clean) {
    foreach ($path in @($build)) {
        if (Test-Path $path) { Remove-Item $path -Recurse -Force }
    }
}
New-Item -ItemType Directory -Force -Path $dist | Out-Null

function Find-VisualStudio {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (-not (Test-Path $vswhere)) { throw "vswhere not found; install Visual Studio 2022" }
    $path = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    if (-not $path) { throw "no Visual Studio installation with C++ tools" }
    return $path
}

$vs = Find-VisualStudio
$msbuild = Join-Path $vs 'MSBuild\Current\Bin\MSBuild.exe'
$wdkTargets = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\build\WindowsKernelModeDriver.targets'
$hasWdk = Test-Path $wdkTargets

Write-Host "visual studio : $vs" -ForegroundColor DarkGray
Write-Host "wdk           : $(if ($hasWdk) { 'found' } else { 'not installed' })" -ForegroundColor DarkGray

# ---- user mode ------------------------------------------------------------
Write-Host "`nbuilding user-mode components" -ForegroundColor Cyan
& cmake -S $root -B $build -A x64 -DCMAKE_BUILD_TYPE=$Configuration
if ($LASTEXITCODE -ne 0) { throw "cmake configure failed" }

& cmake --build $build --config $Configuration --parallel
if ($LASTEXITCODE -ne 0) { throw "cmake build failed" }

# ---- driver ---------------------------------------------------------------
if (-not $SkipDriver) {
    if (-not $hasWdk) {
        Write-Host "`nskipping driver: WDK not installed" -ForegroundColor Yellow
    } else {
        Write-Host "`nbuilding kernel driver" -ForegroundColor Cyan
        & $msbuild (Join-Path $root 'driver\AegisDriver.vcxproj') `
            /p:Configuration=$Configuration /p:Platform=x64 /m /nologo
        if ($LASTEXITCODE -ne 0) { throw "driver build failed" }
    }
}

# ---- collect --------------------------------------------------------------
Write-Host "`ncollecting artifacts" -ForegroundColor Cyan

Get-ChildItem -Path $build -Recurse -File -Include 'aegis-service.exe', 'aegisctl.exe', 'aegis_client.lib' |
    ForEach-Object {
        Copy-Item $_.FullName -Destination $dist -Force
        Write-Host ("  {0}" -f $_.Name) -ForegroundColor Green
    }

$driverSys = Join-Path $build "driver\$Configuration\Aegis.sys"
if (Test-Path $driverSys) {
    Copy-Item $driverSys -Destination $dist -Force
    Write-Host "  Aegis.sys" -ForegroundColor Green
}

foreach ($extra in @('config\aegis.ini', 'driver\AegisDriver.inf')) {
    $source = Join-Path $root $extra
    if (Test-Path $source) {
        Copy-Item $source -Destination $dist -Force
        Write-Host ("  {0}" -f (Split-Path $extra -Leaf)) -ForegroundColor Green
    }
}

Write-Host "`ndone -> $dist" -ForegroundColor Green
