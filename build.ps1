# Builds the HEY3-W09 temporary-root binary (arm64, static, Android 24+ API).
#
#   .\build.ps1
#   .\build.ps1 -Ndk C:\android-ndk-r27c -OutDir .\out
#
# The NDK is looked up in ANDROID_NDK_HOME, then in ..\android-ndk-r27c.
# The PT_TLS alignment patch is applied automatically: bionic refuses to start
# a static executable whose PT_TLS p_align is below 64.
[CmdletBinding()]
param(
    [string]$Ndk = $env:ANDROID_NDK_HOME,
    [string]$OutDir
)

$ErrorActionPreference = "Stop"
$repo = $PSScriptRoot
if (-not $OutDir) { $OutDir = Join-Path $repo "out" }

if (-not $Ndk) {
    $guess = Join-Path (Split-Path $repo -Parent) "android-ndk-r27c"
    if (Test-Path $guess) { $Ndk = $guess }
}
if (-not $Ndk -or -not (Test-Path $Ndk)) {
    throw "Android NDK not found. Set ANDROID_NDK_HOME or pass -Ndk <path>."
}

$hostTag = "windows-x86_64"
$bin = Join-Path $Ndk "toolchains\llvm\prebuilt\$hostTag\bin"
$cc = Join-Path $bin "clang.exe"
$target = @()
if (-not (Test-Path $cc)) {
    # Fall back to the NDK driver wrapper; it only sets --target for us.
    $cc = Join-Path $bin "aarch64-linux-android24-clang.cmd"
    if (-not (Test-Path $cc)) { throw "compiler not found: $cc" }
} else {
    $target = @("--target=aarch64-linux-android24")
}

New-Item -ItemType Directory -Force $OutDir | Out-Null
$out = Join-Path $OutDir "uid0"
Remove-Item $out -ErrorAction SilentlyContinue

& $cc @target -O2 -g -Wall -fno-pie -static -o $out `
    (Join-Path $repo "src\tlsfix.c") (Join-Path $repo "src\uid0.c") -pthread
if ($LASTEXITCODE -ne 0 -or -not (Test-Path $out)) {
    throw "compile failed (exit $LASTEXITCODE)"
}

$py = Get-Command py -ErrorAction SilentlyContinue
if ($py) { & py -3 (Join-Path $repo "scripts\patch_tls.py") $out }
else { & python3 (Join-Path $repo "scripts\patch_tls.py") $out }
if ($LASTEXITCODE -ne 0) { throw "PT_TLS patch failed (exit $LASTEXITCODE)" }

$hash = (Get-FileHash $out -Algorithm SHA256).Hash
Write-Output ("built {0}  {1:N2} MB" -f $out, ((Get-Item $out).Length / 1MB))
Write-Output "sha256 $hash"
