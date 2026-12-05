# Builds entry/libs/arm64-v8a/libfqreality.so for OHOS aarch64.
#
# The third-party sources this needs are vendored under native/third_party in
# their pristine upstream state. The two local modifications REALITY and
# Hysteria2 depend on live in native/patches and are applied to a scratch copy
# under native/build/src, so the vendored trees stay byte-identical to upstream
# and a patch that stops applying is a loud failure instead of silent drift.
#
#   pwsh -File native/build-native.ps1            # incremental
#   pwsh -File native/build-native.ps1 -Clean     # rebuild everything
param(
    [switch]$Clean
)

$ErrorActionPreference = 'Stop'

$Root       = Split-Path $PSScriptRoot -Parent
$ThirdParty = "$PSScriptRoot\third_party"
$Patches    = "$PSScriptRoot\patches"
$BuildDir   = "$PSScriptRoot\build"
$SrcDir     = "$BuildDir\src"
$Ndk        = if ($env:OHOS_NDK) { $env:OHOS_NDK } else { 'C:\tools\command-line-tools\sdk\default\openharmony\native' }
$Clang      = "$Ndk\llvm\bin\clang.exe"
$Ar         = "$Ndk\llvm\bin\llvm-ar.exe"
$Sys        = "$Ndk\sysroot"
$Cpp        = "$Root\entry\src\main\cpp"
$Out        = "$Root\entry\libs\arm64-v8a\libfqreality.so"
$LibPicotls = "$BuildDir\libpicotls.a"
$LibQuicly  = "$BuildDir\libquicly.a"

if ($Clean) {
    Remove-Item "$BuildDir\*.o" -Force -ErrorAction SilentlyContinue
    Remove-Item $LibPicotls -Force -ErrorAction SilentlyContinue
    Remove-Item $LibQuicly -Force -ErrorAction SilentlyContinue
    Remove-Item $SrcDir -Recurse -Force -ErrorAction SilentlyContinue
}

if (-not (Test-Path $Clang)) {
    throw "OHOS clang not found at $Clang (set OHOS_NDK to the DevEco native SDK directory)"
}
New-Item -ItemType Directory -Force -Path $BuildDir | Out-Null

# Stage a patched copy of the vendored sources. git apply is used purely as a
# patch tool here; it does not need a repository.
if (-not (Test-Path "$SrcDir\picotls\lib\picotls.c")) {
    Write-Host 'staging third_party into build/src'
    New-Item -ItemType Directory -Force -Path $SrcDir | Out-Null
    Copy-Item "$ThirdParty\picotls" "$SrcDir\picotls" -Recurse -Force
    Copy-Item "$ThirdParty\quicly"  "$SrcDir\quicly"  -Recurse -Force

    $git = (Get-Command git.exe -ErrorAction SilentlyContinue).Source
    if (-not $git -and (Test-Path 'C:\Program Files\Git\cmd\git.exe')) { $git = 'C:\Program Files\Git\cmd\git.exe' }
    if (-not $git) { throw 'git.exe is required to apply native/patches' }

    $apply = @(
        @('picotls', 'picotls-client-hello-hook-header.patch'),
        @('picotls', 'picotls-client-hello-hook.patch'),
        @('quicly',  'quicly-keepalive-header.patch'),
        @('quicly',  'quicly-keepalive.patch')
    )
    foreach ($a in $apply) {
        $dir = "$SrcDir\$($a[0])"
        Write-Host "  patch $($a[1])"
        Push-Location $dir
        try {
            & $git apply --whitespace=nowarn "$Patches\$($a[1])"
            if ($LASTEXITCODE -ne 0) { throw "failed to apply $($a[1])" }
        } finally {
            Pop-Location
        }
    }
}

$PicotlsSrc = "$SrcDir\picotls"
$QuicSrc    = "$SrcDir\quicly"

$Common = @(
    '-target', 'aarch64-linux-ohos',
    "--sysroot=$Sys",
    '-D__MUSL__', '-D_GNU_SOURCE',
    '-DPTLS_WITHOUT_OPENSSL', '-DPICOQUIC_WITHOUT_OPENSSL',
    '-O2', '-fPIC', '-DNDEBUG', '-fvisibility=hidden',
    '-Wno-unused-function', '-Wno-unused-variable', '-Wno-unused-parameter', '-Wno-sign-compare',
    '-Wno-all', '-Wno-error',
    "-I$QuicSrc\include",
    "-I$QuicSrc\deps\klib",
    "-I$PicotlsSrc\include",
    "-I$PicotlsSrc\deps\cifra\src",
    "-I$PicotlsSrc\deps\cifra\src\ext",
    "-I$PicotlsSrc\deps\micro-ecc",
    "-I$Cpp"
)

# picotls + minicrypto (same file list as picotls' own CMakeLists.txt)
$PicotlsSources = @(
    @("$PicotlsSrc\lib\picotls.c",                    'pt_picotls.o'),
    @("$PicotlsSrc\lib\cifra.c",                      'pt_cifra.o'),
    @("$PicotlsSrc\lib\cifra\x25519.c",               'pt_cf_x25519.o'),
    @("$PicotlsSrc\lib\cifra\chacha20.c",             'pt_cf_chacha20.o'),
    @("$PicotlsSrc\lib\cifra\aes128.c",               'pt_cf_aes128.o'),
    @("$PicotlsSrc\lib\cifra\aes256.c",               'pt_cf_aes256.o'),
    @("$PicotlsSrc\lib\cifra\random.c",               'pt_cf_random.o'),
    @("$PicotlsSrc\lib\minicrypto-pem.c",             'pt_minicrypto_pem.o'),
    @("$PicotlsSrc\lib\uecc.c",                       'pt_uecc.o'),
    @("$PicotlsSrc\lib\pembase64.c",                  'pt_pembase64.o'),
    @("$PicotlsSrc\lib\asn1.c",                       'pt_asn1.o'),
    @("$PicotlsSrc\lib\hpke.c",                       'pt_hpke.o'),
    @("$PicotlsSrc\deps\micro-ecc\uECC.c",            'cf_uECC.o'),
    @("$PicotlsSrc\deps\cifra\src\aes.c",             'cf_aes.o'),
    @("$PicotlsSrc\deps\cifra\src\blockwise.c",       'cf_blockwise.o'),
    @("$PicotlsSrc\deps\cifra\src\chacha20.c",        'cf_chacha20.o'),
    @("$PicotlsSrc\deps\cifra\src\chash.c",           'cf_chash.o'),
    @("$PicotlsSrc\deps\cifra\src\curve25519.c",      'cf_curve25519.o'),
    @("$PicotlsSrc\deps\cifra\src\drbg.c",            'cf_drbg.o'),
    @("$PicotlsSrc\deps\cifra\src\hmac.c",            'cf_hmac.o'),
    @("$PicotlsSrc\deps\cifra\src\gcm.c",             'cf_gcm.o'),
    @("$PicotlsSrc\deps\cifra\src\gf128.c",           'cf_gf128.o'),
    @("$PicotlsSrc\deps\cifra\src\modes.c",           'cf_modes.o'),
    @("$PicotlsSrc\deps\cifra\src\poly1305.c",        'cf_poly1305.o'),
    @("$PicotlsSrc\deps\cifra\src\sha256.c",          'cf_sha256.o'),
    @("$PicotlsSrc\deps\cifra\src\sha512.c",          'cf_sha512.o')
)

if (-not (Test-Path $LibPicotls)) {
    Write-Host 'compiling picotls'
    $objs = @()
    foreach ($p in $PicotlsSources) {
        $obj = Join-Path $BuildDir $p[1]
        Write-Host "  CC  $($p[1])"
        & $Clang @Common -c $p[0] -o $obj
        if ($LASTEXITCODE -ne 0) { throw "failed to compile $($p[0])" }
        $objs += $obj
    }
    & $Ar rcs $LibPicotls $objs
    if ($LASTEXITCODE -ne 0) { throw 'llvm-ar failed (picotls)' }
}

# quicly (the library sources; tests and the command line tools are not needed)
$QuicSources = @(
    @("$QuicSrc\lib\quicly.c",        'q_quicly.o'),
    @("$QuicSrc\lib\defaults.c",      'q_defaults.o'),
    @("$QuicSrc\lib\frame.c",         'q_frame.o'),
    @("$QuicSrc\lib\sendstate.c",     'q_sendstate.o'),
    @("$QuicSrc\lib\recvstate.c",     'q_recvstate.o'),
    @("$QuicSrc\lib\ranges.c",        'q_ranges.o'),
    @("$QuicSrc\lib\bplus_ranges.c",  'q_bplus_ranges.o'),
    @("$QuicSrc\lib\rate.c",          'q_rate.o'),
    @("$QuicSrc\lib\loss.c",          'q_loss.o'),
    @("$QuicSrc\lib\streambuf.c",     'q_streambuf.o'),
    @("$QuicSrc\lib\local_cid.c",     'q_local_cid.o'),
    @("$QuicSrc\lib\remote_cid.c",    'q_remote_cid.o'),
    @("$QuicSrc\lib\sentmap.c",       'q_sentmap.o'),
    @("$QuicSrc\lib\cc-pico.c",       'q_cc-pico.o'),
    @("$QuicSrc\lib\cc-cubic.c",      'q_cc-cubic.o')
)

if (-not (Test-Path $LibQuicly)) {
    Write-Host 'compiling quicly'
    $objs = @()
    foreach ($p in $QuicSources) {
        $obj = Join-Path $BuildDir $p[1]
        Write-Host "  CC  $($p[1])"
        & $Clang @Common -c $p[0] -o $obj
        if ($LASTEXITCODE -ne 0) { throw "failed to compile $($p[0])" }
        $objs += $obj
    }
    & $Ar rcs $LibQuicly $objs
    if ($LASTEXITCODE -ne 0) { throw 'llvm-ar failed (quicly)' }
    Write-Host "  AR  $LibQuicly ($((Get-Item $LibQuicly).Length) bytes)"
}

$AppSources = @('reality_core.c', 'napi_reality.c', 'hy2_client.c', 'hy2_h3.c', 'vmess_client.c', 'doh_client.c')
foreach ($s in $AppSources) {
    $obj = "$BuildDir\$([IO.Path]::GetFileNameWithoutExtension($s)).o"
    Write-Host "compiling $s"
    & $Clang @Common -c "$Cpp\$s" -o $obj 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "$s failed" }
}

Write-Host "linking $Out"
New-Item -ItemType Directory -Force -Path (Split-Path $Out) | Out-Null
# OHOS ships its log API in libhilog_ndk.z, there is no -llog.
& $Clang -target aarch64-linux-ohos "--sysroot=$Sys" -shared -fPIC -o $Out `
    "$BuildDir\napi_reality.o" "$BuildDir\reality_core.o" "$BuildDir\hy2_client.o" "$BuildDir\hy2_h3.o" "$BuildDir\vmess_client.o" "$BuildDir\doh_client.o" `
    $LibQuicly $LibPicotls `
    '-lace_napi.z' '-lhilog_ndk.z' '-lm' '-Wl,-z,max-page-size=16384'
if ($LASTEXITCODE -ne 0) { throw 'link failed' }

$size = (Get-Item $Out).Length
Write-Host "built $Out ($size bytes)"
