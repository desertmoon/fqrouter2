# Full build: native .so + hvigor assembleHap.
#
# The upstream build-native.sh expected a prebuilt libpicotls.a and DevEco on
# macOS; on this machine picotls is cross-compiled from source by
# native/build-native.ps1 (which this script calls first).
#
#   & .\native\build-all.ps1              # incremental
#   & .\native\build-all.ps1 -CleanNative # force native rebuild too
param(
    [switch]$CleanNative
)

$ErrorActionPreference = 'Stop'
$Root = 'C:\Downloads\fqrouter2-build\fqrouter2'

if ($CleanNative) {
    & "$Root\native\build-native.ps1" -Clean
} else {
    & "$Root\native\build-native.ps1"
}
if ($LASTEXITCODE -ne 0) { throw 'native build failed' }

$env:HVIGOR_USER_HOME = 'C:\Downloads\fqrouter2-build\hvigor-home'
$env:DEVECO_SDK_HOME  = 'C:\tools\command-line-tools\sdk'
$env:DEVECO_NODE_HOME = 'C:\tools\command-line-tools\tool\node'
$env:npm_config_cache = 'C:\Downloads\fqrouter2-build\npm-cache'
$env:JAVA_HOME        = 'C:\Program Files (x86)\Android\openjdk\jdk-17.0.14'
$env:PATH             = "$env:JAVA_HOME\bin;$env:PATH"

Push-Location $Root
try {
    & 'C:\tools\command-line-tools\bin\hvigorw.bat' assembleHap --mode module -p product=default --no-daemon
    if ($LASTEXITCODE -ne 0) { throw 'hvigor assembleHap failed' }
} finally {
    Pop-Location
}

$hap = "$Root\entry\build\default\outputs\default\entry-default-signed.hap"
if (Test-Path $hap) {
    $f = Get-Item $hap
    Write-Host "hap: $($f.FullName) ($($f.Length) bytes)"
    Write-Host "sha256: $((Get-FileHash $hap -Algorithm SHA256).Hash)"
}
