# WysseTemp retry harness: reboots and reruns the engine until KernelSU is
# loaded, then verifies su.  Each attempt is one boot (the engine parks on
# failure, so a reboot is the only clean reset).
param(
    [string]$Adb = "C:\platform-tools\adb.exe",
    [string]$Binary = "zjns\timer\timer",
    [int]$Attempts = 6
)

$ErrorActionPreference = "Continue"
$repo = $PSScriptRoot
$dir = "/data/local/tmp/wyssetemp"

function Adb { & $Adb @args 2>$null }

for ($n = 1; $n -le $Attempts; $n++) {
    Write-Output "[host] attempt ${n}/${Attempts}: reboot"
    Adb reboot | Out-Null
    Start-Sleep -Seconds 30
    & $Adb wait-for-device
    $booted = $false
    for ($i = 0; $i -lt 90; $i++) {
        $b = (Adb shell "getprop sys.boot_completed") -join ""
        if ($b.Trim() -eq "1") { $booted = $true; break }
        Start-Sleep -Seconds 2
    }
    if (-not $booted) { Write-Output "[host] boot timeout"; continue }

    & $Adb push (Join-Path $repo $Binary) "$dir/timer" | Out-Null
    Adb shell "chmod 755 $dir/timer; rm -f $dir/auto.log" | Out-Null
    Adb shell "cd $dir && ./timer fake > auto.log 2>&1 < /dev/null &" | Out-Null
    Write-Output "[host] engine started, waiting"

    $loaded = $false
    for ($i = 0; $i -lt 150; $i++) {
        Start-Sleep -Seconds 4
        $log = (Adb shell "cat $dir/auto.log 2>/dev/null") -join "`n"
        if ($log -match "KSU_LOADED") { $loaded = $true; break }
        if ($log -match "parking without reap") { break }
    }
    Adb shell "grep -E 'KSU|ksu|uid=|parking' $dir/auto.log | tail -8" | ForEach-Object { $_ }

    if ($loaded) {
        Write-Output "[host] KSU_LOADED on attempt ${n}"
        Start-Sleep -Seconds 2
        $su = Adb shell "grep -i kernelsu /proc/modules; /data/adb/ksud debug version 2>&1; su -c id 2>&1"
        $su | ForEach-Object { $_ }
        break
    }
    Write-Output "[host] attempt ${n} failed"
}
