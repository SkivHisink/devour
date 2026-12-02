function Import-DevourInstallerNativeFixture([string]$HelperDirectory) {
    $loader = Join-Path $HelperDirectory 'devour-installer-native.ps1'
    $dll = Join-Path $HelperDirectory 'DevourInstallerNative.dll'
    $pin = [regex]::Match([IO.File]::ReadAllText($loader), "DevourInstallerNativeExpectedSha256='([a-f0-9]{64})'")
    if (-not $pin.Success) { throw 'Built native loader has no immutable assembly pin' }
    $bytes = [IO.File]::ReadAllBytes($dll)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $actual = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }
    if ($actual -cne $pin.Groups[1].Value) { throw 'Built helper differs from its exact loader pin' }
    [Reflection.Assembly]::Load($bytes)
}
