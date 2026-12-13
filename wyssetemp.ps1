# One-shot WysseTemp runner: reboot (optional), deploy the engine and wait for
# the verdict.  The engine itself parks on success/failure, so a reboot is the
# only way to clean up afterwards.
#
#   .\wyssetemp.ps1                 # fake cred + KernelSU late-load
#   .\wyssetemp.ps1 -Real           # only real-cred uid-0 shell
#   .\wyssetemp.ps1 -NoReboot       # reuse the current boot
#
# adb: pass -Adb if the one on PATH is not the right build (SuperDisplay ships
# its own server on port 5037).
[CmdletBinding()]
param(
    [string]$Adb = "adb",
    [string]$Device = "",
    [string]$Binary = "",
    [switch]$Real,
    [switch]$NoReboot,
    [int]$WaitSeconds = 900
)

$ErrorActionPreference = "Stop"
$repo = $PSScriptRoot
if (-not $Binary) { $Binary = Join-Path $repo "out\timer" }
if (-not (Test-Path $Binary)) {
    throw "engine binary not found: $Binary (build engine/timer.c first)"
}
$dir = "/data/local/tmp/wyssetemp"
$adbArgs = @()
if ($Device) { $adbArgs = @("-s", $Device) }

function Adb { & $Adb @adbArgs @args 2>$null }

if (-not $NoReboot) {
    Write-Output "[host] rebooting for a clean boot"
    Adb reboot | Out-Null
    Start-Sleep -Seconds 30
}

& $Adb @adbArgs wait-for-device
for ($i = 0; $i -lt 90; $i++) {
    $state = (& $Adb @adbArgs get-state 2>$null) -join ""
    $boot = (& $Adb @adbArgs shell getprop sys.boot_completed 2>$null) -join ""
    if ($state.Trim() -eq "device" -and $boot.Trim() -eq "1") { break }
    Start-Sleep -Seconds 2
}

Adb shell "mkdir -p $dir" | Out-Null
& $Adb @adbArgs push $Binary "$dir/timer" | Out-Null
Adb shell "chmod 755 $dir/timer" | Out-Null

$mode = if ($Real) { "" } else { "fake" }
$log = if ($Real) { "$dir/real.log" } else { "$dir/fake.log" }
$cmd = if ($Real) { "./timer" } else { "./timer fake" }
Adb shell "rm -f $log; cd $dir && setsid $cmd > $(Split-Path $log -Leaf) 2>&1 </dev/null &" | Out-Null
Write-Output "[host] engine started ($cmd)"

$done = $false
for ($i = 0; $i -lt [math]::Ceiling($WaitSeconds / 5); $i++) {
    Start-Sleep -Seconds 5
    $text = (Adb shell "cat $log 2>/dev/null") -join "`n"
    if ($text -match "KSU_LOADED|KSU_MISSING|ROOT_SHELL_OK|parking without reap") {
        $done = $true
        break
    }
}
$tail = Adb shell "tail -40 $log 2>/dev/null"
$tail | ForEach-Object { $_ }
if (-not $done) { Write-Output "[host] no verdict within $WaitSeconds s" }

if ($tail -match "KSU_LOADED") {
    Write-Output ""
    Write-Output "[host] KernelSU loaded, checking su:"
    Adb shell "su -c id"
}
