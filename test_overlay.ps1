param(
    [string]$Adb = "C:\Program Files\SuperDisplay\adb\adb.exe",
    [string]$Binary = "zjns\timer\timer",
    [int]$Attempts = 6
)
$ErrorActionPreference = "Continue"
$repo = $PSScriptRoot
$dir = "/data/local/tmp/wyssetemp"

for ($n = 1; $n -le $Attempts; $n++) {
    Write-Output "[host] attempt ${n}/${Attempts}: reboot"
    & $Adb reboot 2>$null | Out-Null
    Start-Sleep -Seconds 30
    & $Adb wait-for-device
    for ($i = 0; $i -lt 90; $i++) {
        $b = (& $Adb shell "getprop sys.boot_completed") -join ""
        if ($b.Trim() -eq "1") { break }
        Start-Sleep -Seconds 2
    }
    & $Adb push (Join-Path $repo $Binary) "$dir/timer" 2>&1 | Out-Null
    & $Adb shell "chmod 755 $dir/timer; rm -f $dir/auto.log; cd $dir && ./timer fake > auto.log 2>&1 < /dev/null &" | Out-Null
    Write-Output "[host] engine started"
    $loaded = $false
    for ($i = 0; $i -lt 150; $i++) {
        Start-Sleep -Seconds 4
        $log = (& $Adb shell "cat $dir/auto.log 2>/dev/null") -join "`n"
        if ($log -match "KSU_LOADED") { $loaded = $true; break }
        if ($log -match "parking without reap") { break }
    }
    if ($loaded) {
        Write-Output "[host] KSU_LOADED"
        Start-Sleep -Seconds 3
        & $Adb shell "su -c 'id; echo ---SU---; ls -l /system/bin/wyssetest 2>&1; /system/bin/wyssetest 2>&1; echo ---SCRIPTS---; cat /data/local/tmp/mod_postfs.txt /data/local/tmp/mod_service.txt 2>&1; getprop ro.wyssetemp.module; echo ---ENFORCE---; getenforce'" 2>&1
        break
    }
    Write-Output "[host] attempt ${n} failed"
}
