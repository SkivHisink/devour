[CmdletBinding()]
param(
    [ValidateSet('amd64', 'arm64')]
    [string]$Architecture = 'amd64',
    [string]$OutputDirectory = ''
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$version = '2.7.5'
$tag = 'v2.7.5'
$commit = 'b25bb2a8bda814edab39b4246d4e296330a7a29e'
$tree = '01e6f91ad64dda70f18b55f6d5a9b57e6ad012ad'
$sourceArchive = 'openvpn-2.7.5.tar.gz'
$sourceBytes = 2101063
$sourceSha256 = 'c6864b3c7d4e059c7d6ce22d1b5fa646c8b379a06af872eeb9792b6083a44ac4'
$sourceSignature = 'openvpn-2.7.5.tar.gz.asc'
$sourceSignatureBytes = 833
$sourceSignatureSha256 = '22d0e5afe93d890d65c22d8da7390adca70515728781c13fa16cfd5b1dc1ec5f'
$securityKey = 'openvpn-security-key.asc'
$securityKeyBytes = 46504
$securityKeySha256 = '771542b929b4055b2dbbd68f3cc7538fbfeb079d2b71670149fcbc6113112f14'
$securityKeyFingerprint = 'F554A3687412CFFEBDEFE0A312F5F7B42F2B01E7'
$alpineImageSha256 = '14358309a308569c32bdc37e2e0e9694be33a9d99e68afb0f5ff33cc1f695dce'
$alpineImage = "alpine@sha256:$alpineImageSha256"
$sourceDateEpoch = '1782897420'
$architecturePin = @{
    amd64 = @{
        ExecutableBytes = 5852648
        ExecutableSha256 = '3bb741091b1893ff65eac5c38ad6e014134bc274675247b809a4926217f786fb'
        ElfMachine = 62
    }
    arm64 = @{
        ExecutableBytes = 5399952
        ExecutableSha256 = '8eb9c169a612faecf14a825fd7ff3dc2b300b1e31baad9e4801aa5eb0a13cf30'
        ElfMachine = 183
    }
}[$Architecture]
$licenses = [ordered]@{
    'OPENVPN-COPYING' = @{
        Uri = $null
        Bytes = 3820
        Sha256 = '2bb17fe225c16734912c86003329ff44981ddae5f3a55bb2fa55b6938a12241b'
    }
    'OPENSSL-LICENSE.txt' = @{
        Uri = 'https://raw.githubusercontent.com/openssl/openssl/openssl-3.5.7/LICENSE.txt'
        Bytes = 10175
        Sha256 = '7d5450cb2d142651b8afa315b5f238efc805dad827d91ba367d8516bc9d49e7a'
    }
    'LIBCAP-NG-COPYING' = @{
        Uri = 'https://raw.githubusercontent.com/stevegrubb/libcap-ng/v0.8.5/COPYING'
        Bytes = 17992
        Sha256 = '32b1062f7da84967e7019d01ab805935caa7ab7321a7ced0e30ebe75e5df1670'
    }
    'MUSL-COPYRIGHT' = @{
        Uri = 'https://raw.githubusercontent.com/ifduyue/musl/v1.2.5/COPYRIGHT'
        Bytes = 6204
        Sha256 = 'f9bc4423732350eb0b3f7ed7e91d530298476f8fec0c6c427a1c04ade22655af'
    }
    'GCC-COPYING3' = @{
        Uri = 'https://raw.githubusercontent.com/gcc-mirror/gcc/releases/gcc-14.2.0/COPYING3'
        Bytes = 35147
        Sha256 = '8ceb4b9ee5adedde47b31e975c1d90c73ad27b6b165a1dcd80c7c545eb65b903'
    }
    'GCC-COPYING.RUNTIME' = @{
        Uri = 'https://raw.githubusercontent.com/gcc-mirror/gcc/releases/gcc-14.2.0/COPYING.RUNTIME'
        Bytes = 3324
        Sha256 = '9d6b43ce4d8de0c878bf16b54d8e7a10d9bd42b75178153e3af6a815bdc90f74'
    }
}

if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
    $OutputDirectory = "out/.codex-tmp/openvpn-candidate/linux-$Architecture"
}

function Assert-ExactFile {
    param(
        [Parameter(Mandatory)] [string]$Path,
        [Parameter(Mandatory)] [long]$Bytes,
        [Parameter(Mandatory)] [string]$Sha256,
        [Parameter(Mandatory)] [string]$Label
    )
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "$Label is missing: $Path"
    }
    $item = Get-Item -LiteralPath $Path
    $actualHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant()
    if ($item.Length -ne $Bytes -or $actualHash -ne $Sha256) {
        throw "$Label does not match the pinned bytes/SHA-256"
    }
}

$output = [System.IO.Path]::GetFullPath((Join-Path $PWD $OutputDirectory))
[System.IO.Directory]::CreateDirectory($output) | Out-Null
$archivePath = Join-Path $output $sourceArchive
$signaturePath = Join-Path $output $sourceSignature
$securityKeyPath = Join-Path $output $securityKey
$executablePath = Join-Path $output 'openvpn'
$manifestPath = Join-Path $output 'openvpn.manifest.json'

$downloads = @(
    @($archivePath, "https://swupdate.openvpn.org/community/releases/$sourceArchive"),
    @($signaturePath, "https://swupdate.openvpn.org/community/releases/$sourceSignature"),
    @($securityKeyPath, "https://keys.openpgp.org/vks/v1/by-fingerprint/$securityKeyFingerprint")
)
foreach ($download in $downloads) {
    if (-not (Test-Path -LiteralPath $download[0] -PathType Leaf)) {
        Invoke-WebRequest -UseBasicParsing -Uri $download[1] -OutFile $download[0]
    }
}
Assert-ExactFile -Path $archivePath -Bytes $sourceBytes -Sha256 $sourceSha256 -Label 'OpenVPN source archive'
Assert-ExactFile -Path $signaturePath -Bytes $sourceSignatureBytes -Sha256 $sourceSignatureSha256 -Label 'OpenVPN source signature'
Assert-ExactFile -Path $securityKeyPath -Bytes $securityKeyBytes -Sha256 $securityKeySha256 -Label 'OpenVPN security key'

foreach ($entry in $licenses.GetEnumerator()) {
    $path = Join-Path $output $entry.Key
    if ($entry.Value.Uri -and -not (Test-Path -LiteralPath $path -PathType Leaf)) {
        Invoke-WebRequest -UseBasicParsing -Uri $entry.Value.Uri -OutFile $path
    }
}

if (-not (Test-Path -LiteralPath $executablePath -PathType Leaf) -or
    -not (Test-Path -LiteralPath (Join-Path $output 'OPENVPN-COPYING') -PathType Leaf)) {
    $staging = Join-Path $output ('.source-' + [Guid]::NewGuid().ToString('N'))
    [System.IO.Directory]::CreateDirectory($staging) | Out-Null
    try {
        & tar.exe -xzf $archivePath --strip-components=1 -C $staging
        if ($LASTEXITCODE -ne 0) {
            throw 'unable to extract the pinned OpenVPN source archive'
        }
        Copy-Item -LiteralPath (Join-Path $staging 'COPYING') `
            -Destination (Join-Path $output 'OPENVPN-COPYING')
        $dockerArguments = @(
            'run', '--rm', '--platform', "linux/$Architecture",
            '--mount', "type=bind,source=$staging,target=/source,readonly",
            '--mount', "type=bind,source=$output,target=/out",
            '--env', "SOURCE_DATE_EPOCH=$sourceDateEpoch",
            '--env', 'CFLAGS=-O2 -ffile-prefix-map=/work=/_src -fdebug-prefix-map=/work=/_src',
            '--env', 'LDFLAGS=-static',
            $alpineImage,
            'sh', '-lc',
            ('set -eu; ' +
             'apk add --no-cache build-base linux-headers openssl-dev ' +
             'openssl-libs-static zlib-dev zlib-static libcap-ng-dev ' +
             'libcap-ng-static gnupg >/dev/null; ' +
             'mkdir -m 700 /tmp/gnupg; ' +
             'GNUPGHOME=/tmp/gnupg gpg --batch --import /out/openvpn-security-key.asc >/dev/null 2>&1; ' +
             'GNUPGHOME=/tmp/gnupg gpg --batch --verify /out/openvpn-2.7.5.tar.gz.asc /out/openvpn-2.7.5.tar.gz >/dev/null 2>&1; ' +
             'mkdir /work; cp -a /source/. /work/; cd /work; ' +
             './configure --disable-shared --enable-static --disable-plugins ' +
             '--disable-plugin-auth-pam --disable-plugin-down-root ' +
             '--disable-pkcs11 --disable-lzo --disable-lz4 --disable-systemd ' +
             '--disable-dco --disable-selinux --disable-unit-tests ' +
             '--with-crypto-library=openssl >/dev/null; ' +
             'make -j2 LDFLAGS=-all-static >/dev/null; ' +
             'strip src/openvpn/openvpn; cp src/openvpn/openvpn /out/openvpn')
        )
        & docker @dockerArguments
        if ($LASTEXITCODE -ne 0) {
            throw 'pinned Docker/OpenVPN static build failed'
        }
    }
    finally {
        if (Test-Path -LiteralPath $staging) {
            Remove-Item -LiteralPath $staging -Recurse -Force
        }
    }
}

Assert-ExactFile -Path $executablePath -Bytes $architecturePin.ExecutableBytes -Sha256 $architecturePin.ExecutableSha256 -Label 'OpenVPN Linux executable'
foreach ($entry in $licenses.GetEnumerator()) {
    Assert-ExactFile -Path (Join-Path $output $entry.Key) `
        -Bytes $entry.Value.Bytes -Sha256 $entry.Value.Sha256 `
        -Label "OpenVPN bundle license $($entry.Key)"
}

$stream = [System.IO.File]::OpenRead($executablePath)
try {
    $header = [byte[]]::new(20)
    if ($stream.Read($header, 0, $header.Length) -ne $header.Length -or
        $header[0] -ne 0x7f -or $header[1] -ne 0x45 -or
        $header[2] -ne 0x4c -or $header[3] -ne 0x46 -or
        $header[4] -ne 2 -or $header[5] -ne 1) {
        throw 'OpenVPN candidate is not a little-endian ELF64 executable'
    }
    if ([BitConverter]::ToUInt16($header, 18) -ne $architecturePin.ElfMachine) {
        throw "OpenVPN ELF machine does not match $Architecture"
    }
}
finally {
    $stream.Dispose()
}

$manifest = [ordered]@{
    contract = 'ROVPL001'
    version = $version
    tag = $tag
    sourceRepository = 'https://github.com/OpenVPN/openvpn.git'
    sourceCommit = $commit
    sourceTree = $tree
    sourceArchive = $sourceArchive
    sourceArchiveBytes = $sourceBytes
    sourceArchiveSha256 = $sourceSha256
    sourceSignature = $sourceSignature
    sourceSignatureBytes = $sourceSignatureBytes
    sourceSignatureSha256 = $sourceSignatureSha256
    securityKeyFingerprint = $securityKeyFingerprint
    securityKeyFile = $securityKey
    securityKeyBytes = $securityKeyBytes
    securityKeySha256 = $securityKeySha256
    buildImage = $alpineImage
    buildImageSha256 = $alpineImageSha256
    buildPackages = 'alpine=3.22.5 gcc=14.2.0-r6 musl=1.2.5-r12 openssl=3.5.7-r0 libcap-ng=0.8.5-r0'
    buildFlags = '--disable-shared --enable-static --disable-plugins --disable-pkcs11 --disable-lzo --disable-lz4 --disable-systemd --disable-dco LDFLAGS=-all-static'
    platform = 'linux'
    architecture = $Architecture
    executable = 'openvpn'
    executableBytes = $architecturePin.ExecutableBytes
    executableSha256 = $architecturePin.ExecutableSha256
    signature = 'UPSTREAM_GPG_SOURCE_AND_TOOLCHAIN_DIGEST_PINNED_REPRODUCIBLE_BUILD'
    linkage = 'STATIC_MUSL_OPENSSL'
    licenseFiles = @($licenses.Keys)
    configTransport = 'SEALED_MEMFD_FD3'
    processContainment = 'SYSTEMD_CONTROL_GROUP_PDEATHSIG_PROCESS_GROUP'
    routingPolicy = 'OPENVPN_MARK_NETLINK_RESOLVED_NFTABLES'
    acceptance = 'ENGINE_BUNDLE_VERIFIED_NOT_LIVE_ACCEPTED'
}
[System.IO.File]::WriteAllText(
    $manifestPath,
    ($manifest | ConvertTo-Json -Depth 5) + "`n",
    [System.Text.UTF8Encoding]::new($false))

Write-Output "OpenVPN Linux engine bundle: $output"
Write-Output "SHA256: $($architecturePin.ExecutableSha256)"
Write-Output 'Acceptance: ENGINE_BUNDLE_VERIFIED_NOT_LIVE_ACCEPTED'
