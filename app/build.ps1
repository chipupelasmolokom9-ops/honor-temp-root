param(
    [string]$SdkRoot = "$env:LOCALAPPDATA\Temp\opencode\androidsdk",
    [string]$JavaHome = "C:\Program Files\Java\jdk-21",
    [string]$Out = ""
)
$ErrorActionPreference = "Stop"
$here = $PSScriptRoot
if (-not $Out) { $Out = Join-Path $here "out\WysseTemp.apk" }

$build = Join-Path $here "build"
$bt = Join-Path $SdkRoot "bt\android-14"
if (-not (Test-Path (Join-Path $bt "aapt2.exe"))) { $bt = Join-Path $SdkRoot "bt" }
$androidJar = Join-Path $SdkRoot "plat\android-35\android.jar"
$aapt2 = Join-Path $bt "aapt2.exe"
$d8 = Join-Path $bt "d8.bat"
$zipalign = Join-Path $bt "zipalign.exe"
$apksigner = Join-Path $bt "apksigner.bat"
$javac = Join-Path $JavaHome "bin\javac.exe"
$keytool = Join-Path $JavaHome "bin\keytool.exe"
$keystore = Join-Path $here "debug.keystore"

Remove-Item $build -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force "$build\obj", "$build\dex", "$build\assets", (Split-Path $Out) | Out-Null

# app assets (fonts, avatar); the engine binary comes from the known-good backup
if (Test-Path (Join-Path $here "res")) {
    & $aapt2 compile --dir (Join-Path $here "res") -o "$build\res.zip"
    if ($LASTEXITCODE -ne 0) { throw "aapt2 compile failed" }
}
if (Test-Path (Join-Path $here "assets")) {
    Get-ChildItem (Join-Path $here "assets") -Force | ForEach-Object {
        Copy-Item $_.FullName (Join-Path "$build\assets" $_.Name) -Recurse -Force
    }
}
Copy-Item (Join-Path $here "..\backup\hey3-w09-ab15936612\timer") "$build\assets\timer" -Force

$shizukuJar = Join-Path $SdkRoot "aar\api-12.2.0\classes.jar"
$shizukuProviderJar = Join-Path $SdkRoot "aar\provider-12.2.0\classes.jar"
$shizukuAidlJar = Join-Path $SdkRoot "aar\aidl-12.2.0.jar"

# 1. compile java
$sources = Get-ChildItem "$here\src" -Recurse -Filter *.java | ForEach-Object { $_.FullName }
& $javac -source 8 -target 8 -encoding UTF-8 -classpath "$androidJar;$shizukuJar;$shizukuProviderJar;$shizukuAidlJar" -d "$build\obj" $sources
if ($LASTEXITCODE -ne 0) { throw "javac failed" }

# 2. dex
Push-Location $build
& $d8 --lib $androidJar --min-api 26 --output "$build\dex" `
    (Get-ChildItem "$build\obj" -Recurse -Filter *.class | ForEach-Object { $_.FullName }) $shizukuJar $shizukuProviderJar $shizukuAidlJar
if ($LASTEXITCODE -ne 0) { Pop-Location; throw "d8 failed" }
Pop-Location

# 3. link base apk with manifest + assets
& $aapt2 link -o "$build\base.apk" -I $androidJar --manifest "$here\AndroidManifest.xml" `
    --min-sdk-version 26 --target-sdk-version 36 -R "$build\res.zip" -A "$build\assets"
if ($LASTEXITCODE -ne 0) { throw "aapt2 link failed" }

# 4. put classes.dex into the apk
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = [System.IO.Compression.ZipFile]::Open("$build\base.apk", "Update")
try {
    $entry = $zip.GetEntry("classes.dex")
    if ($entry) { $entry.Delete() }
    [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
        $zip, "$build\dex\classes.dex", "classes.dex") | Out-Null
} finally { $zip.Dispose() }

# 5. align + sign
& $zipalign -f 4 "$build\base.apk" "$build\aligned.apk"
if ($LASTEXITCODE -ne 0) { throw "zipalign failed" }

if (-not (Test-Path $keystore)) {
    & $keytool -genkeypair -keystore $keystore -storepass android -keypass android `
        -alias androiddebugkey -keyalg RSA -keysize 2048 -validity 10000 `
        -dname "CN=Android Debug,O=Android,C=US" | Out-Null
}

& $apksigner sign --ks $keystore --ks-pass pass:android --key-pass pass:android `
    --out $Out "$build\aligned.apk"
if ($LASTEXITCODE -ne 0) { throw "apksigner failed" }

& $apksigner verify $Out | Out-Null
Write-Output "built $Out"
