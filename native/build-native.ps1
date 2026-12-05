# Builds entry/libs/arm64-v8a/libfqreality.so for OHOS aarch64.
#
# Windows port of build-native.sh. The original script assumed DevEco on macOS and
# a prebuilt libpicotls.a under /tmp; here picotls is cross-compiled from source
# (with the ptls_set_client_hello_hook patch) into native/build/libpicotls.a,
# and quicly is cross-compiled from source into native/build/libquicly.a.
#
#   pwsh -File native/build-native.ps1            # incremental
#   pwsh -File native/build-native.ps1 -Clean     # rebuild everything
param(
    [switch]$Clean
)

$ErrorActionPreference = 'Stop'

$Root        = 'C:\Downloads\fqrouter2-build\fqrouter2'
$PicotlsSrc  = 'C:\Downloads\fqrouter2-build\native\picotls-master'
$QuicSrc     = 'C:\Downloads\fqrouter2-build\native\quicly-master'
$BuildDir    = 'C:\Downloads\fqrouter2-build\native\build'
$Ndk         = 'C:\tools\command-line-tools\sdk\default\openharmony\native'
$Clang       = "$Ndk\llvm\bin\clang.exe"
$Ar          = "$Ndk\llvm\bin\llvm-ar.exe"
$Sys         = "$Ndk\sysroot"
$Cpp         = "$Root\entry\src\main\cpp"
$Out         = "$Root\entry\libs\arm64-v8a\libfqreality.so"
$LibPicotls  = "$BuildDir\libpicotls.a"
$LibQuicly   = "$BuildDir\libquicly.a"

if ($Clean) {
    Remove-Item "$BuildDir\*.o" -Force -ErrorAction SilentlyContinue
    Remove-Item $LibPicotls -Force -ErrorAction SilentlyContinue
    Remove-Item $LibQuicly -Force -ErrorAction SilentlyContinue
}
New-Item -ItemType Directory -Force -Path $BuildDir | Out-Null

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

# quicly (source list from quic_compile.ps1 — matches quicly-master/lib/*.c)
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

Write-Host 'compiling reality_core.c'
& $Clang @Common -c "$Cpp\reality_core.c" -o "$BuildDir\reality_core.o" 2>&1 | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'reality_core.c failed' }

Write-Host 'compiling napi_reality.c'
& $Clang @Common -c "$Cpp\napi_reality.c" -o "$BuildDir\napi_reality.o" 2>&1 | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'napi_reality.c failed' }

Write-Host 'compiling hy2_client.c'
& $Clang @Common -c "$Cpp\hy2_client.c" -o "$BuildDir\hy2_client.o" 2>&1 | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'hy2_client.c failed' }

Write-Host 'compiling hy2_h3.c'
& $Clang @Common -c "$Cpp\hy2_h3.c" -o "$BuildDir\hy2_h3.o" 2>&1 | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'hy2_h3.c failed' }

Write-Host 'compiling vmess_client.c'
& $Clang @Common -c "$Cpp\vmess_client.c" -o "$BuildDir\vmess_client.o" 2>&1 | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'vmess_client.c failed' }

Write-Host 'compiling doh_client.c'
& $Clang @Common -c "$Cpp\doh_client.c" -o "$BuildDir\doh_client.o" 2>&1 | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'doh_client.c failed' }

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
