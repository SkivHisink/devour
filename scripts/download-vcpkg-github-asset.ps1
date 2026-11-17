<#
.SYNOPSIS
Downloads a vcpkg asset through a certificate-validating transport.

.DESCRIPTION
This is a TLS-preserving fallback for Windows build agents where WinHTTP or
Schannel cannot acquire credentials and the bundled curl does not trust the
machine's intercepting root. When DEVOUR_VCPKG_PYTHON is set, every HTTPS asset
uses Python/OpenSSL augmented with the public roots from the Windows certificate
store; GitHub CLI remains a GitHub-only fallback. It never disables certificate
or hostname verification.

The script is intended for vcpkg's experimental x-script asset source. vcpkg
still verifies the downloaded bytes against the SHA-512 recorded by the port,
so this helper is transport only and is not an integrity authority.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [Uri] $Url,

    [Parameter(Mandatory = $true)]
    [string] $Destination,

    [string] $GitHubCli,

    [string] $PythonExecutable
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Test-Python3Executable {
    param(
        [Parameter(Mandatory = $true)]
        [string] $Path
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        return $false
    }
    try {
        $versionOutput = & $Path --version 2>&1 | Out-String
        return $LASTEXITCODE -eq 0 -and
            $versionOutput.Trim() -match '^Python 3\.'
    }
    catch {
        return $false
    }
}

if ($Url.Scheme -ne 'https') {
    throw "Only HTTPS vcpkg asset URLs are allowed: '$Url'."
}

$allowedHosts = @(
    'api.github.com',
    'codeload.github.com',
    'github.com',
    'objects.githubusercontent.com',
    'release-assets.githubusercontent.com'
)
if ($PythonExecutable -or $env:DEVOUR_VCPKG_PYTHON -or $Url.DnsSafeHost -notin $allowedHosts) {
    $python = if ($PythonExecutable) {
        $PythonExecutable
    }
    elseif ($env:DEVOUR_VCPKG_PYTHON) {
        $env:DEVOUR_VCPKG_PYTHON
    }
    else {
        $resolvedPython = $null
        foreach ($candidateName in @('py.exe', 'python3.exe', 'python.exe', 'python')) {
            $command = Get-Command $candidateName -CommandType Application `
                -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($command -and
                (Test-Python3Executable -Path $command.Source)) {
                $resolvedPython = $command.Source
                break
            }
        }
        $resolvedPython
    }
    if (-not $python -or -not (Test-Python3Executable -Path $python)) {
        throw 'Python 3 is required for verified non-GitHub vcpkg asset downloads.'
    }

    $pythonSource = @'
import os
import pathlib
import shutil
import ssl
import sys
import tempfile
import urllib.parse
import urllib.request

url = sys.argv[1]
destination = pathlib.Path(sys.argv[2]).resolve()
if urllib.parse.urlsplit(url).scheme.lower() != "https":
    raise RuntimeError("only HTTPS asset URLs are allowed")

context = ssl.create_default_context()
if sys.platform == "win32" and hasattr(ssl, "enum_certificates"):
    roots = []
    for certificate, encoding, trust in ssl.enum_certificates("ROOT"):
        server_auth = "1.3.6.1.5.5.7.3.1"
        if encoding == "x509_asn" and (trust is True or server_auth in trust):
            roots.append(ssl.DER_cert_to_PEM_cert(certificate))
    if roots:
        context.load_verify_locations(cadata="".join(roots))

class HttpsRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlsplit(newurl).scheme.lower() != "https":
            raise RuntimeError(f"non-HTTPS redirect refused: {code}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)

opener = urllib.request.build_opener(
    urllib.request.HTTPSHandler(context=context), HttpsRedirect())
destination.parent.mkdir(parents=True, exist_ok=True)
temporary = None
try:
    with tempfile.NamedTemporaryFile(
        mode="wb", dir=destination.parent, prefix=destination.name + ".",
        suffix=".part", delete=False) as output:
        temporary = pathlib.Path(output.name)
        with opener.open(url, timeout=180) as response:
            if urllib.parse.urlsplit(response.geturl()).scheme.lower() != "https":
                raise RuntimeError("final asset URL is not HTTPS")
            shutil.copyfileobj(response, output, length=1024 * 1024)
        output.flush()
        os.fsync(output.fileno())
    if temporary.stat().st_size == 0:
        raise RuntimeError("asset download returned an empty file")
    os.replace(temporary, destination)
    temporary = None
finally:
    if temporary is not None:
        temporary.unlink(missing_ok=True)
'@
    $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($pythonSource))
    $bootstrap = "import base64;exec(base64.b64decode('$encoded'))"
    & $python -c $bootstrap $Url.AbsoluteUri $Destination
    if ($LASTEXITCODE -ne 0) {
        throw "Verified Python asset download failed with exit code $LASTEXITCODE."
    }
    return
}

if ($GitHubCli) {
    if (-not (Test-Path -LiteralPath $GitHubCli -PathType Leaf)) {
        throw "GitHub CLI was not found at '$GitHubCli'."
    }
    $gh = (Resolve-Path -LiteralPath $GitHubCli).Path
}
else {
    $command = Get-Command gh.exe -CommandType Application -ErrorAction SilentlyContinue |
        Select-Object -First 1
    if (-not $command) {
        $command = Get-Command gh -CommandType Application -ErrorAction SilentlyContinue |
            Select-Object -First 1
    }
    if (-not $command) {
        throw 'GitHub CLI is required for the verified vcpkg GitHub asset fallback.'
    }
    $gh = $command.Source
}

$destinationPath = [IO.Path]::GetFullPath($Destination)
$destinationDirectory = Split-Path -Parent $destinationPath
if (-not $destinationDirectory) {
    throw "Destination must include a parent directory: '$Destination'."
}
New-Item -ItemType Directory -Force -Path $destinationDirectory | Out-Null

$operationId = [Guid]::NewGuid().ToString('N')
$partialPath = "$destinationPath.$operationId.part"

try {
    $startInfo = [Diagnostics.ProcessStartInfo]::new()
    $startInfo.FileName = $gh
    $startInfo.Arguments = "api `"$($Url.AbsoluteUri)`""
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true

    $process = [Diagnostics.Process]::new()
    $process.StartInfo = $startInfo
    if (-not $process.Start()) {
        throw 'GitHub CLI did not start.'
    }

    $assetStream = [IO.File]::Open(
        $partialPath,
        [IO.FileMode]::CreateNew,
        [IO.FileAccess]::Write,
        [IO.FileShare]::None)
    try {
        $copyTask = $process.StandardOutput.BaseStream.CopyToAsync($assetStream)
        $errorTask = $process.StandardError.ReadToEndAsync()
        $process.WaitForExit()
        [void] $copyTask.GetAwaiter().GetResult()
        $detail = $errorTask.GetAwaiter().GetResult().Trim()
    }
    finally {
        $assetStream.Dispose()
    }

    if ($process.ExitCode -ne 0) {
        if (-not $detail) {
            $detail = 'No diagnostic output was produced.'
        }
        throw "GitHub CLI download failed with exit code $($process.ExitCode): $detail"
    }

    $asset = Get-Item -LiteralPath $partialPath
    if ($asset.Length -eq 0) {
        throw "GitHub CLI returned an empty asset for '$Url'."
    }

    Move-Item -LiteralPath $partialPath -Destination $destinationPath -Force
}
finally {
    Remove-Item -LiteralPath $partialPath -Force -ErrorAction SilentlyContinue
}
