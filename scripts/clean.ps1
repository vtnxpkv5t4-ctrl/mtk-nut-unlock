param(
    [switch]$IncludeRelease
)

$ErrorActionPreference = "Stop"
$Root = Resolve-Path (Join-Path $PSScriptRoot "..")
Set-Location $Root

$paths = @(
    ".pytest_cache",
    ".pytest-unused",
    "build",
    "mtk_nut_unlock.egg-info",
    "MTK_NUT_UNLOCK.build",
    "MTK_NUT_UNLOCK.onefile-build",
    "mtk_nut_unlock.build",
    "__main__.build",
    "dist\MTK_NUT_UNLOCK.build",
    "dist\MTK_NUT_UNLOCK.onefile-build",
    "dist\mtk_nut_unlock.build",
    "dist\__main__.build"
)

if ($IncludeRelease) {
    $paths += @(
        "dist",
        "MTK_NUT_UNLOCK.dist",
        "mtk_nut_unlock.dist",
        "__main__.dist"
    )
}

foreach ($name in $paths) {
    $target = Join-Path $Root $name
    if (-not (Test-Path $target)) { continue }
    Remove-Item $target -Recurse -Force -ErrorAction SilentlyContinue
    if (Test-Path $target) {
        Write-Host "WARN: could not fully remove $name (close running exe first)" -ForegroundColor Yellow
    } else {
        Write-Host "Removed $name"
    }
}

foreach ($name in @("nuitka-crash-report.xml", "aqtinstall.log")) {
    $target = Join-Path $Root $name
    if (Test-Path $target) {
        Remove-Item $target -Force
        Write-Host "Removed $name"
    }
}

Get-ChildItem $Root -Filter "*.spec" -File -ErrorAction SilentlyContinue | ForEach-Object {
    Remove-Item $_.FullName -Force
    Write-Host "Removed $($_.Name)"
}

Get-ChildItem $Root -Recurse -Directory -Filter "__pycache__" -ErrorAction SilentlyContinue | ForEach-Object {
    Remove-Item $_.FullName -Recurse -Force
}

Write-Host "Clean done"
if (-not $IncludeRelease) {
    Write-Host "Current dist release preserved. Use -IncludeRelease to remove release outputs." -ForegroundColor Cyan
}
