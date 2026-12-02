param(
 [ValidateSet('tidy','build','headers','test','test-safe','audit')][string]$Step='build',
 [ValidateRange(1,64)][int]$Jobs=6
)
$ErrorActionPreference='Stop'
$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$work=Join-Path $root 'out\android\combined-go'
$go=Join-Path $root 'out\toolchains\go1.25.13-windows-amd64\runtime\go\bin\go.exe'
$ndk=Join-Path $root 'out\toolchains\android-sdk\ndk\27.2.12479018'
if((Get-FileHash -LiteralPath $go -Algorithm SHA256).Hash.ToLowerInvariant() -ne '3bb20857d8c61715618e4dc1463af5dac56874665dda15093258164a95c9bac6'){throw 'Pinned Go executable hash mismatch'}
if((Get-Content -LiteralPath (Join-Path $ndk 'source.properties') -Raw) -notmatch 'Pkg.Revision\s*=\s*27[.]2[.]12479018'){throw 'Pinned NDK mismatch'}
$bin=Join-Path $ndk 'toolchains\llvm\prebuilt\windows-x86_64\bin'
New-Item -ItemType Directory -Force -Path (Join-Path $root 'out\diag\tmp')|Out-Null
foreach($dir in @('gopath','build','artifacts')){New-Item -ItemType Directory -Force -Path (Join-Path $work $dir)|Out-Null}
$env:TEMP=Join-Path $root 'out\diag\tmp';$env:TMP=$env:TEMP;$env:TMPDIR=$env:TEMP
$env:GOMAXPROCS=[string]$Jobs;$env:GOFLAGS="-p=$Jobs";$env:GOTOOLCHAIN='local';$env:GOWORK='off'
$env:GOPATH=Join-Path $work 'gopath';$env:GOMODCACHE=Join-Path $root 'out\android\offline\go-mod-cache';$env:GOCACHE=Join-Path $work 'build'
$proxies=@(([Uri](Join-Path $env:GOMODCACHE 'cache\download')).AbsoluteUri)
foreach($name in @('go-android-cache','go-android-awg-cache','go-android-sing-box-cache')) {
 $proxies+=([Uri](Join-Path $root "out\android\offline\go-proxies\$name")).AbsoluteUri
}
$env:GOPROXY=($proxies -join ',')+',off';$env:GOSUMDB='off';$env:GONOSUMDB='*';$env:GONOPROXY='none'
$env:GOOS='android';$env:GOARCH='arm64';$env:CGO_ENABLED='1'
$env:CC=Join-Path $bin 'aarch64-linux-android28-clang.cmd'
$env:CGO_CFLAGS='-O2 -fPIC';$env:CGO_CPPFLAGS='';$env:CGO_LDFLAGS='-Wl,-soname=libdevour-go-engines.so -Wl,-z,max-page-size=16384'
$tags='linux,with_gvisor,with_quic,with_utls'
Push-Location $work
try {
 switch($Step){
  'tidy' { & $go mod tidy; if($LASTEXITCODE -ne 0){throw 'Offline module closure failed'} }
  'build' {
   Write-Output 'A4 shared-TUN single-runtime Android WG+AWG+sing-box build, Git-free offline inputs'
   & $go version
   Write-Output "go build -mod=mod -tags $tags -ldflags -buildid= -trimpath -buildvcs=false -buildmode c-shared -o artifacts/libdevour-go-engines.so ."
   & $go build -mod=mod -tags $tags -ldflags '-buildid=' -trimpath -buildvcs=false -buildmode c-shared -o artifacts/libdevour-go-engines.so .
   if($LASTEXITCODE -ne 0){throw 'Combined runtime build failed'}
   $artifact=Join-Path $work 'artifacts/libdevour-go-engines.so'
   Write-Output "PASS bytes=$((Get-Item -LiteralPath $artifact).Length) sha256=$((Get-FileHash -LiteralPath $artifact -Algorithm SHA256).Hash.ToLowerInvariant())"
  }
  { $_ -in 'test','test-safe' } {
   $env:GOOS='windows';$env:GOARCH='amd64';$env:CGO_ENABLED='0';$env:CC='';$env:CGO_LDFLAGS=''
   if ($Step -eq 'test-safe') {
    Write-Output 'Synthetic shared-TUN/parser/fd tests only; no VPN engine or sockets are started'
    $safeFiles = @('mux.go','nat.go','probe.go','mux_test.go','nat_test.go','probe_test.go') |
        ForEach-Object { './tunmux/' + $_ }
    & $go test -parallel $Jobs -mod=mod -buildvcs=false -count=1 -v @safeFiles
   } else {
    & $go test -parallel $Jobs -mod=mod -buildvcs=false -count=1 -v ./tunmux
   }
   if($LASTEXITCODE -ne 0){throw 'Shared TUN, probe, and real localhost WireGuard tests failed'}
   & $go test -parallel $Jobs -mod=mod -buildvcs=false -count=1 -v ./packetjournal
   if($LASTEXITCODE -ne 0){throw 'Packet journal tests failed'}
   # Parser-only tests preserve existing negative binary handoff fixtures.
   foreach($package in @('wgapi','awgapi')){
    $parser=if($package -eq 'wgapi'){'rbmh'}else{'rbma'}
    Push-Location $package
    try { & $go test -parallel $Jobs -mod=mod -buildvcs=false -count=1 -v "$parser.go" "${parser}_test.go"; if($LASTEXITCODE -ne 0){throw "$package parser tests failed"} }finally{Pop-Location}
   }
   $deviceModules = @()
   if ($Step -eq 'test') { $deviceModules = @('golang.zx2c4.com/wireguard/device','github.com/amnezia-vpn/amneziawg-go/v3/device') }
   foreach($module in $deviceModules) {
    & $go test -parallel $Jobs -mod=mod -buildvcs=false -count=1 -v $module -run '^TestDevour'
    if($LASTEXITCODE -ne 0){throw "$module device overlay tests failed"}
   }
   foreach($engine in @('wireguard-go','amneziawg-go')) {
    & $go test -parallel $Jobs -mod=mod -buildvcs=false -count=1 -v "./_fdtests/$engine/factory_test.go"
    if($LASTEXITCODE -ne 0){throw "$engine exact factory ownership tests failed"}
   }
  }
  'headers' {
   # The combined main only imports Go packages, so c-shared emits no main .h.
   # Generate the exact cgo export headers of the two JNI engine packages.
   foreach($package in @('wgapi','awgapi')){
    $obj=Join-Path $work "artifacts\cgo-headers\$package"
    New-Item -ItemType Directory -Force -Path $obj|Out-Null
    & $go tool cgo -objdir $obj -exportheader "artifacts/$package-go-export.h" "$package/api-android.go" "$package/traffic-android.go" "$package/standby-android.go"
    if($LASTEXITCODE -ne 0){throw "$package generated cgo header failed"}
   }
  }
  'audit' {
   $lib=Join-Path $work 'artifacts\libdevour-go-engines.so'
   & (Join-Path $bin 'llvm-readelf.exe') -h -d -l $lib
   if($LASTEXITCODE -ne 0){throw 'ELF audit failed'}
  }
 }
} finally {Pop-Location}
