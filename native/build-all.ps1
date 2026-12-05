# Full build: native .so + hvigor assembleHap.
#
#   & .\native\build-all.ps1              # incremental
#   & .\native\build-all.ps1 -CleanNative # force native rebuild too
#
# Tool locations come from the environment so the script is not tied to one
# machine; the defaults match a stock DevEco Studio command-line-tools install
# on Windows. Set DEVECO_HOME to the directory that holds `sdk`, `tool` and
# `bin` if yours lives elsewhere.
param(
    [switch]$CleanNative
)

$ErrorActionPreference = 'Stop'
$Root = Split-Path $PSScriptRoot -Parent

if (-not $env:DEVECO_HOME) { $env:DEVECO_HOME = 'C:\tools\command-line-tools' }
$Deveco = $env:DEVECO_HOME
if (-not (Test-Path "$Deveco\sdk")) { throw "DEVECO_HOME does not look like a DevEco install: $Deveco" }

if ($CleanNative) {
    & "$PSScriptRoot\build-native.ps1" -Clean
} else {
    & "$PSScriptRoot\build-native.ps1"
}
if ($LASTEXITCODE -ne 0) { throw 'native build failed' }

# hvigor and ohpm both insist on writing under $HOME, which is not always
# writable; keep their state next to the build instead.
$env:HVIGOR_USER_HOME = if ($env:HVIGOR_USER_HOME) { $env:HVIGOR_USER_HOME } else { Join-Path $Root '..\hvigor-home' }
$env:DEVECO_SDK_HOME  = "$Deveco\sdk"
$env:DEVECO_NODE_HOME = "$Deveco\tool\node"
$env:npm_config_cache = if ($env:npm_config_cache) { $env:npm_config_cache } else { Join-Path $Root '..\npm-cache' }

# hvigor shells out to java; a JDK 17 must be on PATH or the build dies with
# "spawn java ENOENT" long before it reports anything useful.
if (-not $env:JAVA_HOME) {
    $candidates = @(
        'C:\Program Files (x86)\Android\openjdk\jdk-17.0.14',
        'C:\Program Files\Android\openjdk\jdk-17.0.14',
        "$Deveco\jbr"
    )
    foreach ($c in $candidates) { if (Test-Path "$c\bin\java.exe") { $env:JAVA_HOME = $c; break } }
}
if (-not $env:JAVA_HOME) { throw 'JAVA_HOME is not set and no JDK 17 was found' }
$env:PATH = "$env:JAVA_HOME\bin;$env:PATH"

Push-Location $Root
try {
    # hvigor prints warnings on stderr and still exits 0, while with
    # $ErrorActionPreference='Stop' any stderr line becomes a terminating error.
    # Judge the build by its own banner instead of by the exit code or the stream.
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $log = & "$Deveco\bin\hvigorw.bat" assembleHap --mode module -p product=default --no-daemon 2>&1
    } finally {
        $ErrorActionPreference = $previous
    }
    if ($log | Select-String -SimpleMatch 'BUILD FAILED') {
        $log | Select-Object -Last 30 | ForEach-Object { Write-Host $_ }
        throw 'hvigor assembleHap failed'
    }
    if (-not ($log | Select-String -SimpleMatch 'BUILD SUCCESSFUL')) {
        $log | Select-Object -Last 30 | ForEach-Object { Write-Host $_ }
        throw 'hvigor produced neither BUILD SUCCESSFUL nor BUILD FAILED'
    }
} finally {
    Pop-Location
}

$hap = "$Root\entry\build\default\outputs\default\entry-default-signed.hap"
if (-not (Test-Path $hap)) { $hap = "$Root\entry\build\default\outputs\default\entry-default-unsigned.hap" }
if (Test-Path $hap) {
    $f = Get-Item $hap
    Write-Host "hap: $($f.FullName) ($($f.Length) bytes)"
    Write-Host "sha256: $((Get-FileHash $hap -Algorithm SHA256).Hash)"
}
