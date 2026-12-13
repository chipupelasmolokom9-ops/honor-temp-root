param([string]$Out = "")
$ErrorActionPreference = "Stop"
$here = $PSScriptRoot
if (-not $Out) { $Out = Join-Path $here "out\wyssetemp-edge.zip" }
$stage = Join-Path $env:TEMP ("wyssetemp-edge-" + [guid]::NewGuid().ToString("N"))

New-Item -ItemType Directory -Path $stage | Out-Null
Copy-Item "$here\module.prop", "$here\post-fs-data.sh", "$here\service.sh", "$here\revert.sh" -Destination $stage
# module.prop must be at the zip root; shell scripts too.
New-Item -ItemType Directory -Path (Split-Path $Out) -Force | Out-Null
if (Test-Path $Out) { Remove-Item $Out -Force }
Compress-Archive -Path "$stage\*" -DestinationPath $Out -Force
Remove-Item $stage -Recurse -Force
Write-Output "built $Out"
