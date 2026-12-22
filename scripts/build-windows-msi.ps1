[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string] $BuildDirectory,

    [string] $AuditedZipPath,

    [Parameter(Mandatory = $true)]
    [string] $WixRoot,

    [Parameter(Mandatory = $true)]
    [string] $WixExtensionsRoot,

    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[0-9A-Fa-f]{64}$')]
    [string] $ExpectedWixExecutableSha256,

    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[0-9A-Fa-f]{64}$')]
    [string] $ExpectedWixUiExtensionSha256,

    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[0-9A-Fa-f]{64}$')]
    [string] $ExpectedUnsignedZipSha256,

    [string] $SecuritySummaryPath,

    # Builds the MSI from the exact hash-pinned ZIP WITHOUT a release security
    # verdict, for local install testing only. The proof then records
    # NOT_SCANNED_LOCAL_TEST_ONLY and no RBMSI002 PASS line is printed.
    [switch] $SkipSecurityVerdictForLocalTest,

    [Parameter(Mandatory = $true)]
    [string] $OutputDirectory
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$expectedWixVersion = '4.0.4+a8592982'
$pinnedWixExecutableSha256 =
    '1d8188b48ef69c5e5c2fd6c67ad42ae663bf8f71cc75509fd5d88f2fdc875523'
$pinnedWixUiExtensionSha256 =
    '8a6491809b698edd9644945e5c739e1bf9d3315192e3885981c7be754afcb2ff'
# WixToolset.Util.wixext 4.0.4, Authenticode "WiX Toolset (.NET Foundation)".
$pinnedWixUtilExtensionSha256 =
    'de8aaf38656fac0642cb33d2a0534c34b43ab4eedaf695071cd02878e91199ac'
$expectedUpgradeCode = '3293EA6A-A489-504C-B448-46C35EB18FB8'
$proofSchema = 'devour.windows-msi-proof.v1'
$proofVerdict =
    'UNSIGNED_MSI_PAYLOAD_AND_METADATA_VERIFIED_NOT_INSTALLER_LIFECYCLE_ACCEPTED'

function Resolve-RequiredLeaf {
    param(
        [Parameter(Mandatory = $true)][string] $Path,
        [Parameter(Mandatory = $true)][string] $Description
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "$Description is unavailable."
    }
    $item = Get-Item -LiteralPath $Path -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "$Description must not be a reparse point."
    }
    return $item.FullName
}

function Resolve-RequiredDirectory {
    param(
        [Parameter(Mandatory = $true)][string] $Path,
        [Parameter(Mandatory = $true)][string] $Description
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Container)) {
        throw "$Description is unavailable."
    }
    $item = Get-Item -LiteralPath $Path -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "$Description must not be a reparse point."
    }
    return $item.FullName
}

function Get-Sha256 {
    param([Parameter(Mandatory = $true)][string] $Path)

    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Assert-Sha256Sidecar {
    param(
        [Parameter(Mandatory = $true)][string] $PayloadPath,
        [Parameter(Mandatory = $true)][string] $ExpectedSha256
    )

    $sidecarPath = Resolve-RequiredLeaf "$PayloadPath.sha256" 'SHA-256 sidecar'
    $sidecar = (Get-Content -LiteralPath $sidecarPath -Raw -Encoding utf8).Trim()
    $expectedLine =
        "$($ExpectedSha256.ToLowerInvariant())  $([IO.Path]::GetFileName($PayloadPath))"
    if ($sidecar -cne $expectedLine) {
        throw "SHA-256 sidecar does not bind the expected payload: '$sidecarPath'."
    }
}

function Write-Sha256Sidecar {
    param(
        [Parameter(Mandatory = $true)][string] $PayloadPath,
        [Parameter(Mandatory = $true)][string] $Sha256
    )

    [IO.File]::WriteAllText(
        "$PayloadPath.sha256",
        "$($Sha256.ToLowerInvariant())  $([IO.Path]::GetFileName($PayloadPath))`n",
        [Text.UTF8Encoding]::new($false))
}

function Get-CpackString {
    param(
        [Parameter(Mandatory = $true)][string] $ConfigText,
        [Parameter(Mandatory = $true)][string] $Name
    )

    $pattern = '(?m)^set\({0} "([^"]+)"\)\r?$' -f [regex]::Escape($Name)
    $match = [regex]::Match($ConfigText, $pattern)
    if (-not $match.Success) {
        throw "CPack configuration does not define $Name."
    }
    return $match.Groups[1].Value
}

function Import-VsDevEnvironment {
    $programFilesX86 = [Environment]::GetFolderPath('ProgramFilesX86')
    $vswherePath = Join-Path $programFilesX86 `
        'Microsoft Visual Studio\Installer\vswhere.exe'
    $vswhere = Resolve-RequiredLeaf $vswherePath 'Visual Studio locator'
    $installation = @(
        & $vswhere -latest -products '*' `
            -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 `
            -property installationPath 2>&1)
    if ($LASTEXITCODE -ne 0 -or $installation.Count -ne 1) {
        throw "Visual Studio C++ toolchain discovery failed.`n$($installation | Out-String)"
    }
    $vsDevCmd = Resolve-RequiredLeaf `
        (Join-Path ([string] $installation[0]) 'Common7\Tools\VsDevCmd.bat') `
        'Visual Studio developer environment'
    $captureScript = Join-Path ([IO.Path]::GetTempPath()) (
        'devour-vsdev-' + [Guid]::NewGuid().ToString('N') + '.cmd')
    $captureText = "@echo off`r`n" +
        "call `"$vsDevCmd`" -no_logo -arch=x64 -host_arch=x64 >nul`r`n" +
        "if errorlevel 1 exit /b %errorlevel%`r`n" +
        "set`r`n"
    try {
        [IO.File]::WriteAllText(
            $captureScript,
            $captureText,
            [Text.Encoding]::ASCII)
        $environmentLines = @(& $captureScript 2>&1)
        if ($LASTEXITCODE -ne 0) {
            # The captured output contains process environment values. Never
            # include it in diagnostics, including a failed toolchain setup.
            throw "Visual Studio developer environment failed with exit code $LASTEXITCODE."
        }
    }
    finally {
        if (Test-Path -LiteralPath $captureScript -PathType Leaf) {
            Remove-Item -LiteralPath $captureScript -Force
        }
    }
    foreach ($line in $environmentLines) {
        $text = [string] $line
        $separator = $text.IndexOf('=')
        if ($separator -le 0) {
            continue
        }
        $name = $text.Substring(0, $separator)
        $value = $text.Substring($separator + 1)
        [Environment]::SetEnvironmentVariable($name, $value, 'Process')
    }
    return $vsDevCmd
}

function Get-WixFailureDiagnostics {
    param([Parameter(Mandatory = $true)][string] $LogPath)

    # Read only the bounded tool-generated log, never process environment or
    # arbitrary command output. Scratch cleanup otherwise removes this evidence.
    if (-not (Test-Path -LiteralPath $LogPath -PathType Leaf)) {
        return 'WiX diagnostic log is unavailable.'
    }
    $item = Get-Item -LiteralPath $LogPath -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or
        $item.Length -gt 1048576) {
        return 'WiX diagnostic log is not a bounded regular file.'
    }
    $diagnostics = @(Get-Content -LiteralPath $item.FullName -Encoding utf8 |
        Where-Object { $_ -match '\berror WIX[0-9]{4}\b' } |
        Select-Object -First 32 |
        ForEach-Object {
            $safeLine = [regex]::Replace($_, '[\x00-\x08\x0B-\x1F\x7F]', '')
            if ($safeLine.Length -gt 2048) { $safeLine = $safeLine.Substring(0, 2048) }
            $safeLine
        })
    if ($diagnostics.Count -eq 0) {
        return 'WiX diagnostic log contains no recognized error code.'
    }
    return ($diagnostics -join "`n")
}

function Assert-WixStagePathLengths {
    param(
        [Parameter(Mandatory = $true)][string] $ArchivePath,
        [Parameter(Mandatory = $true)][string] $StageDirectory
    )

    # WiX 4's native cabinet helper does not reliably handle MAX_PATH. Refuse
    # an overlong staging layout before launching it; do not alter payload names.
    $stagePrefix = [IO.Path]::GetFullPath($StageDirectory).TrimEnd('\', '/') + '\'
    $archive = [IO.Compression.ZipFile]::OpenRead($ArchivePath)
    try {
        foreach ($entry in $archive.Entries) {
            if (-not $entry.FullName.EndsWith('/') -and
                ($stagePrefix.Length + $entry.FullName.Length) -gt 240) {
                throw 'WiX 4 staging path exceeds the safe length; use a shorter checkout path.'
            }
        }
    }
    finally {
        $archive.Dispose()
    }
}

function Resolve-CpackExecutable {
    param(
        [Parameter(Mandatory = $true)][string] $BuildRoot
    )

    $cachePath = Join-Path $BuildRoot 'CMakeCache.txt'
    if (Test-Path -LiteralPath $cachePath -PathType Leaf) {
        $cache = Get-Content -LiteralPath $cachePath -Raw -Encoding utf8
        $match = [regex]::Match(
            $cache,
            '(?m)^CMAKE_COMMAND:INTERNAL=(.+)$')
        if ($match.Success) {
            $candidate = Join-Path `
                ([IO.Path]::GetDirectoryName($match.Groups[1].Value.Trim())) `
                'cpack.exe'
            if (Test-Path -LiteralPath $candidate -PathType Leaf) {
                return Resolve-RequiredLeaf $candidate 'configured CPack executable'
            }
        }
    }
    $command = Get-Command cpack.exe -CommandType Application -ErrorAction Stop |
        Select-Object -First 1
    return Resolve-RequiredLeaf $command.Source 'CPack executable'
}

function Expand-SafeZip {
    param(
        [Parameter(Mandatory = $true)][string] $ArchivePath,
        [Parameter(Mandatory = $true)][string] $Destination
    )

    [IO.Directory]::CreateDirectory($Destination) | Out-Null
    $destinationRoot = [IO.Path]::GetFullPath($Destination)
    $destinationPrefix = $destinationRoot.TrimEnd('\', '/') +
        [IO.Path]::DirectorySeparatorChar
    $seen = [Collections.Generic.HashSet[string]]::new(
        [StringComparer]::OrdinalIgnoreCase)
    [long] $totalUncompressedBytes = 0
    [int] $fileCount = 0
    $archive = [IO.Compression.ZipFile]::OpenRead($ArchivePath)
    try {
        foreach ($entry in $archive.Entries) {
            $entryName = $entry.FullName.Replace('\', '/')
            if ([string]::IsNullOrWhiteSpace($entryName) -or
                $entryName.Length -gt 4096 -or
                $entryName.StartsWith('/') -or
                $entryName.Contains(':')) {
                throw "ZIP contains an unsafe entry name '$entryName'."
            }
            $parts = @($entryName.Split('/') | Where-Object { $_ -ne '' })
            if ($parts.Count -eq 0 -or
                @($parts | Where-Object { $_ -in @('.', '..') }).Count -ne 0) {
                throw "ZIP contains a non-canonical entry name '$entryName'."
            }
            $relative = [string]::Join([IO.Path]::DirectorySeparatorChar, $parts)
            $target = [IO.Path]::GetFullPath((Join-Path $destinationRoot $relative))
            if (-not $target.StartsWith(
                    $destinationPrefix,
                    [StringComparison]::OrdinalIgnoreCase)) {
                throw "ZIP entry escapes its extraction root: '$entryName'."
            }
            if ($entryName.EndsWith('/')) {
                [IO.Directory]::CreateDirectory($target) | Out-Null
                continue
            }
            if (-not $seen.Add($relative)) {
                throw "ZIP contains a duplicate case-insensitive entry '$entryName'."
            }
            $totalUncompressedBytes += $entry.Length
            $fileCount += 1
            if ($entry.Length -gt 1073741824 -or
                $totalUncompressedBytes -gt 2147483648 -or
                $fileCount -gt 20000) {
                throw 'ZIP exceeds the bounded payload size or file count.'
            }
            [IO.Directory]::CreateDirectory(
                [IO.Path]::GetDirectoryName($target)) | Out-Null
            [IO.Compression.ZipFileExtensions]::ExtractToFile(
                $entry,
                $target,
                $false)
        }
    }
    finally {
        $archive.Dispose()
    }
}

function Resolve-SingleArchiveRoot {
    param([Parameter(Mandatory = $true)][string] $ExtractionRoot)

    $entries = @(Get-ChildItem -LiteralPath $ExtractionRoot -Force)
    if ($entries.Count -ne 1 -or -not $entries[0].PSIsContainer) {
        throw 'Audited ZIP must contain exactly one root directory.'
    }
    return $entries[0].FullName
}

function Get-RelativeFileMap {
    param([Parameter(Mandatory = $true)][string] $Root)

    $prefix = $Root.TrimEnd('\', '/') + [IO.Path]::DirectorySeparatorChar
    $map = [Collections.Generic.Dictionary[string, object]]::new(
        [StringComparer]::OrdinalIgnoreCase)
    foreach ($file in Get-ChildItem -LiteralPath $Root -Recurse -Force -File) {
        if (($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Payload contains a reparse point '$($file.FullName)'."
        }
        $relative = $file.FullName.Substring($prefix.Length).Replace('\', '/')
        if ($relative -match '(?i)[.]wxi?$') {
            throw "Installer payload contains an internal WiX source file '$relative'."
        }
        if ($map.ContainsKey($relative)) {
            throw "Payload contains a duplicate path '$relative'."
        }
        $map.Add($relative, [ordered]@{
            path = $file.FullName
            length = [long] $file.Length
            sha256 = Get-Sha256 $file.FullName
        })
    }
    return (, $map)
}

function Get-DevourOptionalMsiFileIds {
    # These stay optional; the deferred guard checks selected repin replacements.
    return [ordered]@{
        'bin/wintun.dll' = 'CM_FP_bin.wintun.dll'
        'bin/engines/hysteria2/hysteria.exe' = 'CM_FP_bin.engines.hysteria2.hysteria.exe'
        'bin/engines/xray/xray.exe' = 'CM_FP_bin.engines.xray.xray.exe'
        'bin/engines/xray/wintun.dll' = 'CM_FP_bin.engines.xray.wintun.dll'
        'bin/engines/amneziawg/tunnel.dll' = 'CM_FP_bin.engines.amneziawg.tunnel.dll'
        'bin/engines/amneziawg/wintun.dll' = 'CM_FP_bin.engines.amneziawg.wintun.dll'
    }
}

function Get-DevourMsiRepinPlan {
    param([Parameter(Mandatory)][string]$SourceRoot, [Parameter(Mandatory)]$PayloadFiles)
    $allowlist = Join-Path $SourceRoot 'packaging/windows/DevourMsiRepinFiles.inc'
    $linePattern = '^DEVOUR_MSI_REPIN\(L"([A-Za-z0-9]+)", L"([a-z0-9./-]+)", L"(CM_CP_[A-Za-z0-9_.]+)"\)$'
    foreach ($line in [IO.File]::ReadAllLines($allowlist)) {
        if ($line -cnotmatch $linePattern) { throw 'Invalid MSI repin allowlist entry.' }
        $name, $relative, $component = $Matches[1], $Matches[2], $Matches[3]
        $payload = $PayloadFiles[$relative]
        if ($null -eq $payload) { continue }
        $digest = $payload.sha256
        if ($digest -cnotmatch '^[a-f0-9]{64}$') { throw "Invalid audited PE digest for '$relative'." }
        [pscustomobject]@{
            Name = $name
            Relative = $relative
            Component = $component
            Sha256 = $digest
        }
    }
}

function New-DevourOptionalMsiPatch {
    param([Parameter(Mandatory)][string]$BasePatch,
          [Parameter(Mandatory)][AllowEmptyCollection()][string[]]$PayloadPaths,
          [object[]]$RepinPlan = @())
    [xml]$patch = $BasePatch
    if ($patch.DocumentElement.LocalName -cne 'CPackWiXPatch') { throw 'Invalid base CPack WiX patch.' }
    $optional = Get-DevourOptionalMsiFileIds
    foreach ($relative in $optional.Keys) {
        if ($PayloadPaths -cnotcontains $relative) { continue }
        # CMake 3.9+ patch fragments add attributes to the identified File.
        # Keep the original payload name/bytes, rather than disguising an EXE.
        $fragment = $patch.CreateElement('CPackWiXFragment')
        $fragment.SetAttribute('Id', $optional[$relative])
        $fragment.SetAttribute('Vital', 'no')
        [void]$patch.DocumentElement.AppendChild($fragment)
    }
    foreach ($file in $RepinPlan) {
        # The root guard sets this directory only for a changed, protected
        # installed file. MSI performs removal and rollback inside its script.
        $fragment = $patch.CreateElement('CPackWiXFragment')
        $fragment.SetAttribute('Id', $file.Component)
        $remove = $patch.CreateElement('RemoveFile')
        $remove.SetAttribute('Id', "DevourRepin$($file.Name)")
        $remove.SetAttribute('Name', [IO.Path]::GetFileName($file.Relative))
        $remove.SetAttribute('Property', "DevourRepin$($file.Name)Directory")
        $remove.SetAttribute('On', 'install')
        [void]$fragment.AppendChild($remove)
        [void]$patch.DocumentElement.AppendChild($fragment)
    }
    return $patch.OuterXml
}

function Assert-DevourMsiRepinTables {
    param($Database, [object[]]$RepinPlan, [string]$RepinPins)
    if ($RepinPlan.Count -eq 0) { return }
    if ((Get-MsiProperty $Database 'DevourRepinPins') -cne $RepinPins) {
        throw 'MSI replacement pins do not match the audited ZIP.'
    }
    $sequence = @{}
    foreach ($action in @('DevourValidateCanonicalRoot','CostInitialize','InstallInitialize','RemoveFiles','InstallFiles')) {
        $sequence[$action] = Get-MsiSingleField $Database (
            "SELECT ``Sequence`` FROM ``InstallExecuteSequence`` WHERE ``Action``='$action'") 1 -Integer
    }
    if ($sequence.DevourValidateCanonicalRoot -ge $sequence.CostInitialize -or
        $sequence.InstallInitialize -ge $sequence.RemoveFiles -or
        $sequence.RemoveFiles -ge $sequence.InstallFiles) {
        throw 'MSI pinned-file removal must run in the rollback transaction before InstallFiles.'
    }
    foreach ($file in $RepinPlan) {
        $row = "DevourRepin$($file.Name)"
        $where = "FROM ``RemoveFile`` WHERE ``FileKey``='$row'"
        $name = Get-MsiSingleField $Database "SELECT ``FileName`` $where" 1
        if (($name -csplit '\|')[-1] -cne [IO.Path]::GetFileName($file.Relative) -or
            (Get-MsiSingleField $Database "SELECT ``Component_`` $where" 1) -cne $file.Component -or
            (Get-MsiSingleField $Database "SELECT ``DirProperty`` $where" 1) -cne "${row}Directory" -or
            (Get-MsiSingleField $Database "SELECT ``InstallMode`` $where" 1 -Integer) -ne 1) {
            throw "MSI replacement row '$row' is outside the audited file and install-only scope."
        }
    }
}

function Assert-DevourMsiOptionalFileTables {
    param([Parameter(Mandatory)]$Database, [Parameter(Mandatory)]$MsiFiles)
    $optional = Get-DevourOptionalMsiFileIds
    foreach ($relative in $MsiFiles.Keys) {
        $file = $MsiFiles[$relative]
        $attributes = Get-MsiSingleField $Database ("SELECT ``Attributes`` FROM ``File`` WHERE ``File``='$($file.id)'") 1 -Integer
        $mustBeVital = -not $optional.Contains($relative)
        if ($mustBeVital -ne (($attributes -band 512) -ne 0) -or
            (-not $mustBeVital -and $file.id -cne $optional[$relative])) {
            throw "MSI optional/core File Vital policy changed for '$relative'."
        }
    }
}

function Assert-DevourMsiUninstallCleanupTables {
    param([Parameter(Mandatory)]$Database)
    $sequence=@{}
    foreach($spec in @(@('DevourRollbackUninstallTransaction',3329,'DevourRollbackUninstallTransaction'),
        @('DevourPrepareUninstallTransaction',3073,'DevourPrepareUninstallTransaction'),
        @('DevourRemoveService',3649,'DevourRemoveInstallerService'),
        @('DevourCleanupUninstallTransactions',3649,'DevourCleanupUninstallTransactions'))){
        $action=$spec[0];$query="SELECT ``Type``, ``Source``, ``Target`` FROM ``CustomAction`` WHERE ``Action``='$action'"
        $setter="SELECT ``Type``, ``Source``, ``Target`` FROM ``CustomAction`` WHERE ``Action``='Set$action'"
        if((Get-MsiSingleField $Database $query 1 -Integer) -ne $spec[1] -or
           (Get-MsiSingleField $Database $query 2) -cne 'DevourMsiGuardBinary' -or
           (Get-MsiSingleField $Database $query 3) -cne $spec[2] -or
           (Get-MsiSingleField $Database $setter 1 -Integer) -ne 51 -or
           (Get-MsiSingleField $Database $setter 2) -cne $action -or
           (Get-MsiSingleField $Database $setter 3) -cne '[DevourInstallAttempt]'){
            throw 'MSI uninstall cleanup phases must be fixed SYSTEM rollback/preparation/commit actions with only the original attempt identity.'
        }
        $sequence[$action]=Get-MsiSingleField $Database ("SELECT ``Sequence`` FROM ``InstallExecuteSequence`` WHERE ``Action``='$action'") 1 -Integer
        $setterSequence=Get-MsiSingleField $Database ("SELECT ``Sequence`` FROM ``InstallExecuteSequence`` WHERE ``Action``='Set$action'") 1 -Integer
        $condition=Get-MsiSingleField $Database ("SELECT ``Condition`` FROM ``InstallExecuteSequence`` WHERE ``Action``='$action'") 1
        if($setterSequence -ge $sequence[$action] -or $condition -cne 'REMOVE~="ALL" AND NOT UPGRADINGPRODUCTCODE'){
            throw 'MSI uninstall cleanup lost its checked data order or full-uninstall-only scope.'
        }
    }
    $remove=Get-MsiSingleField $Database "SELECT ``Sequence`` FROM ``InstallExecuteSequence`` WHERE ``Action``='RemoveFiles'" 1 -Integer
    $finalize=Get-MsiSingleField $Database "SELECT ``Sequence`` FROM ``InstallExecuteSequence`` WHERE ``Action``='InstallFinalize'" 1 -Integer
    if(-not($sequence.DevourRollbackUninstallTransaction -lt $sequence.DevourPrepareUninstallTransaction -and
        $sequence.DevourPrepareUninstallTransaction -lt $remove -and $remove -lt $sequence.DevourRemoveService -and
        $sequence.DevourRemoveService -lt $sequence.DevourCleanupUninstallTransactions -and $sequence.DevourCleanupUninstallTransactions -lt $finalize)){
        throw 'MSI uninstall cleanup must stop reversibly before RemoveFiles and delete owned state only in post-RemoveFiles commit actions.'
    }
}

function Get-DevourOfflineMsiFileMap {
    param([string]$MsiPath, [string]$ExtractionRoot, [string]$WixExecutable)
    # Decompilation reads the database/cabinets. It never invokes Windows Installer
    # actions. -sui avoids the WiX 4.0.4 null Error-table decompiler bug; UI is
    # still checked independently against the actual read-only database below.
    if (Test-Path -LiteralPath $ExtractionRoot) { throw 'Offline MSI extraction exists.' }
    New-Item -ItemType Directory -Path $ExtractionRoot -ErrorAction Stop | Out-Null
    $xmlPath=Join-Path $ExtractionRoot 'payload.wxs'
    $export=Join-Path $ExtractionRoot 'export'
    $output=@(& $WixExecutable msi decompile $MsiPath -sui -o $xmlPath -x $export 2>&1)
    if ($LASTEXITCODE -ne 0) { throw "Offline MSI decompilation failed: $($output | Out-String)" }
    $settings=[Xml.XmlReaderSettings]::new();$settings.DtdProcessing=[Xml.DtdProcessing]::Prohibit
    $reader=[Xml.XmlReader]::Create($xmlPath,$settings)
    try { $doc=[Xml.XmlDocument]::new();$doc.XmlResolver=$null;$doc.Load($reader) } finally { $reader.Dispose() }
    $map=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
    $ids=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($file in $doc.SelectNodes("//*[local-name()='File']")) {
        $id=$file.GetAttribute('Id');$name=$file.GetAttribute('Name')
        if ($id -cnotmatch '^[A-Za-z_][A-Za-z0-9_.]*$' -or -not $ids.Add($id)) { throw 'Invalid/duplicate cabinet file identity.' }
        $parts=[Collections.Generic.List[string]]::new();$parts.Add($name)
        $node=$file.ParentNode.ParentNode
        while ($node.LocalName -ceq 'Directory' -and $node.GetAttribute('Id') -cne 'INSTALL_ROOT') {
            $parts.Insert(0,$node.GetAttribute('Name'));$node=$node.ParentNode
        }
        if ($node.LocalName -cne 'Directory' -or $node.GetAttribute('Id') -cne 'INSTALL_ROOT') { throw 'MSI payload outside INSTALL_ROOT.' }
        foreach ($part in $parts) {
            if ([string]::IsNullOrWhiteSpace($part) -or $part -in @('.','..') -or $part -match '[\\/:*?"<>|]' -or $part.TrimEnd(' ','.') -cne $part) { throw 'Unsafe MSI payload path.' }
        }
        $relative=$parts -join '/'
        $path=Resolve-RequiredLeaf (Join-Path $export ('File/'+$id)) 'offline cabinet file'
        if ($map.ContainsKey($relative)) { throw 'Duplicate MSI payload path.' }
        $map.Add($relative,[ordered]@{id=$id;path=$path;length=(Get-Item -LiteralPath $path).Length;sha256=Get-Sha256 $path})
    }
    $actual=@(Get-ChildItem -LiteralPath (Join-Path $export 'File') -Force -Recurse -File)
    if ($map.Count -eq 0 -or $actual.Count -ne $map.Count) { throw 'Incomplete offline cabinet extraction.' }
    return (, $map)
}

function Get-MsiProperty {
    param(
        [Parameter(Mandatory = $true)] $Database,
        [Parameter(Mandatory = $true)][string] $Name
    )

    if ($Name -notmatch '^[A-Za-z0-9_]+$') {
        throw "Unsafe MSI property name '$Name'."
    }
    $query = "SELECT ``Value`` FROM ``Property`` WHERE ``Property``='$Name'"
    $view = $null
    $record = $null
    try {
        $view = $Database.GetType().InvokeMember(
            'OpenView',
            [Reflection.BindingFlags]::InvokeMethod,
            $null,
            $Database,
            @($query))
        $view.GetType().InvokeMember(
            'Execute',
            [Reflection.BindingFlags]::InvokeMethod,
            $null,
            $view,
            $null) | Out-Null
        $record = $view.GetType().InvokeMember(
            'Fetch',
            [Reflection.BindingFlags]::InvokeMethod,
            $null,
            $view,
            $null)
        if ($null -eq $record) {
            throw "MSI property '$Name' is unavailable."
        }
        return [string] $record.GetType().InvokeMember(
            'StringData',
            [Reflection.BindingFlags]::GetProperty,
            $null,
            $record,
            @(1))
    }
    finally {
        if ($null -ne $record) {
            [void] [Runtime.InteropServices.Marshal]::FinalReleaseComObject($record)
        }
        if ($null -ne $view) {
            try {
                $view.GetType().InvokeMember(
                    'Close',
                    [Reflection.BindingFlags]::InvokeMethod,
                    $null,
                    $view,
                    $null) | Out-Null
            }
            finally {
                [void] [Runtime.InteropServices.Marshal]::FinalReleaseComObject($view)
            }
        }
    }
}

function Get-MsiRowCount {
    param($Database,[string]$Query)
    $view=$null;$record=$null;$count=0
    try{
        $view=$Database.GetType().InvokeMember('OpenView',[Reflection.BindingFlags]::InvokeMethod,$null,$Database,@($Query))
        $view.GetType().InvokeMember('Execute',[Reflection.BindingFlags]::InvokeMethod,$null,$view,$null)|Out-Null
        while($true){
            $record=$view.GetType().InvokeMember('Fetch',[Reflection.BindingFlags]::InvokeMethod,$null,$view,$null)
            if($null -eq $record){break}
            $count++;[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($record);$record=$null
        }
        return $count
    }finally{
        if($record){[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($record)}
        if($view){try{$view.GetType().InvokeMember('Close',[Reflection.BindingFlags]::InvokeMethod,$null,$view,$null)|Out-Null}finally{[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($view)}}
    }
}

function Assert-DevourMsiCanonicalRootTables {
    param($Database)
    foreach($table in @('InstallUISequence','InstallExecuteSequence')){
        $sequence=@{}
        foreach($action in @('DevourValidateCanonicalRoot','LaunchConditions','CostInitialize')){
            $sequence[$action]=Get-MsiSingleField $Database ("SELECT ``Sequence`` FROM ``$table`` WHERE ``Action``='$action'") 1 -Integer
        }
        if(-not ($sequence.DevourValidateCanonicalRoot -lt $sequence.LaunchConditions -and $sequence.LaunchConditions -lt $sequence.CostInitialize)){throw 'MSI native canonical root guard must run in both sequences before costing'}
    }
    foreach($action in @('DevourValidateCanonicalRoot','DevourReportInstallFailure')){
        $query="SELECT ``Type``, ``Source``, ``Target`` FROM ``CustomAction`` WHERE ``Action``='$action'"
        if((Get-MsiSingleField $Database $query 1 -Integer) -ne 1 -or (Get-MsiSingleField $Database $query 2) -cne 'DevourMsiGuardBinary' -or (Get-MsiSingleField $Database $query 3) -cne $action){throw 'MSI query/report native action provenance invalid'}
    }
    foreach($pair in @(@('DevourGuardDirectory','Devour'),@('DevourGuardFile','provision-agent.ps1'))){
        if((Get-MsiSingleField $Database ("SELECT ``Value`` FROM ``Property`` WHERE ``Property``='$($pair[0])'") 1) -cne $pair[1]){throw 'MSI immutable guard metadata invalid'}
    }
    if((Get-MsiRowCount $Database "SELECT ``Condition`` FROM ``LaunchCondition`` WHERE ``Condition``='DevourRootGuardPassed'") -ne 1){throw 'MSI native guard admission condition missing'}
    if((Get-MsiSingleField $Database "SELECT ``ComponentId`` FROM ``CompLocator`` WHERE ``Signature_``='DevourProvisionerSignature'" 1) -cne '{BF36405B-D4EA-5D98-B199-AA1397335B27}') {throw 'MSI protected GUI continuity component GUID invalid'}
    if((Get-MsiSingleField $Database "SELECT ``Type`` FROM ``CompLocator`` WHERE ``Signature_``='DevourProvisionerSignature'" 1 -Integer) -ne 1) {throw 'MSI protected GUI continuity locator type invalid'}
    foreach($obsolete in @('DevourClearPriorDirectory','DevourCapturePriorDirectory','SetDevourExecuteRootGuard')){
        if((Get-MsiRowCount $Database ("SELECT ``Action`` FROM ``CustomAction`` WHERE ``Action``='$obsolete'")) -ne 0){throw 'MSI obsolete first-sequence-only guard survives'}
    }
    if((Get-MsiRowCount $Database "SELECT ``Property`` FROM ``Property`` WHERE ``Property``='WIXUI_INSTALLDIR'") -ne 0) {throw 'MSI public GUI directory override survives'}
    $secure=(Get-MsiSingleField $Database "SELECT ``Value`` FROM ``Property`` WHERE ``Property``='SecureCustomProperties'" 1).Split(';')
    foreach($required in @('INSTALL_ROOT','DEVOUR_TARGET_USER_SID','WIX_UPGRADE_DETECTED','WIX_DOWNGRADE_DETECTED','DEVOUR_SETUP_LAUNCHES_APP')){if($secure -cnotcontains $required){throw 'MSI required UI/server property transport missing'}}
    if((Get-MsiSingleField $Database "SELECT ``Value`` FROM ``Property`` WHERE ``Property``='DEVOUR_SETUP_LAUNCHES_APP'" 1) -cne '0'){throw 'MSI application restart must default to the standalone commit owner'}
    if((Get-MsiSingleField $Database "SELECT ``Sequence`` FROM ``InstallExecuteSequence`` WHERE ``Action``='DevourReportInstallFailure'" 1 -Integer) -ne -3){throw 'MSI failure reporter must run on execute failure'}
    foreach($pair in @(@('DevourStageScriptGuard','DevourStageRelocation'),@('DevourFinalScriptGuard','DevourProvisionService'),@('DevourPrepareScriptGuard','DevourPrepareRollbackState'))){
        $guard=$pair[0];$script=$pair[1]
        $query="SELECT ``Type``, ``Source``, ``Target`` FROM ``CustomAction`` WHERE ``Action``='$guard'"
        $expectedGuardType=3073
        if((Get-MsiSingleField $Database $query 1 -Integer) -ne $expectedGuardType -or (Get-MsiSingleField $Database $query 2) -cne 'DevourMsiGuardBinary' -or (Get-MsiSingleField $Database $query 3) -cne 'DevourVerifyScriptLeaves'){throw 'MSI privileged script leaf guard provenance invalid'}
        $guardSequence=Get-MsiSingleField $Database ("SELECT ``Sequence`` FROM ``InstallExecuteSequence`` WHERE ``Action``='$guard'") 1 -Integer
        $scriptSequence=Get-MsiSingleField $Database ("SELECT ``Sequence`` FROM ``InstallExecuteSequence`` WHERE ``Action``='$script'") 1 -Integer
        if($guard -in @('DevourStageScriptGuard','DevourFinalScriptGuard') -and $guardSequence -le (Get-MsiSingleField $Database "SELECT ``Sequence`` FROM ``InstallExecuteSequence`` WHERE ``Action``='InstallFiles'" 1 -Integer)){throw 'MSI installation script leaf guard must follow actual InstallFiles'}
        if($guard -ceq 'DevourFinalScriptGuard' -and $guardSequence -le (Get-MsiSingleField $Database "SELECT ``Sequence`` FROM ``InstallExecuteSequence`` WHERE ``Action``='RemoveExistingProducts'" 1 -Integer)){throw 'MSI repin verification must follow cached product removal'}
        $setter="SELECT ``Type``, ``Source``, ``Target`` FROM ``CustomAction`` WHERE ``Action``='Set$guard'"
        $setterSequence=Get-MsiSingleField $Database ("SELECT ``Sequence`` FROM ``InstallExecuteSequence`` WHERE ``Action``='Set$guard'") 1 -Integer
        $expectedData=if($guard -ceq 'DevourFinalScriptGuard'){'[DevourCanonicalGuiRoot]|[DevourRequiredRepinPins]'}else{'[DevourCanonicalGuiRoot]'}
        if($guardSequence -ge $scriptSequence -or $setterSequence -ge $guardSequence -or (Get-MsiSingleField $Database $setter 1 -Integer) -ne 51 -or (Get-MsiSingleField $Database $setter 2) -cne $guard -or (Get-MsiSingleField $Database $setter 3) -cne $expectedData){throw 'MSI private leaf guard data/order invalid'}
        $guardCondition=Get-MsiSingleField $Database ("SELECT ``Condition`` FROM ``InstallExecuteSequence`` WHERE ``Action``='$guard'") 1
        $scriptCondition=Get-MsiSingleField $Database ("SELECT ``Condition`` FROM ``InstallExecuteSequence`` WHERE ``Action``='$script'") 1
        if($guard -ceq 'DevourStageScriptGuard'){
            if($guardCondition -cne 'WIX_UPGRADE_DETECTED AND NOT REMOVE~="ALL"' -or
                $scriptCondition -cne 'DevourLegacyUpgradeDetected AND NOT REMOVE~="ALL"'){
                throw 'MSI cached removals must see the current leaf guard, with early provisioning limited to native-verified legacy upgrades'
            }
        }elseif($guardCondition -cne $scriptCondition){
            throw 'MSI script action can bypass its leaf guard'
        }
    }
    $commit="SELECT ``Type``, ``Source``, ``Target`` FROM ``CustomAction`` WHERE ``Action``='DevourCommitInstallSuccess'"
    $remove="SELECT ``Type``, ``Source``, ``Target`` FROM ``CustomAction`` WHERE ``Action``='DevourRemoveService'"
    if((Get-MsiSingleField $Database $remove 1 -Integer) -ne 3649 -or (Get-MsiSingleField $Database $remove 2) -cne 'DevourMsiGuardBinary' -or (Get-MsiSingleField $Database $remove 3) -cne 'DevourRemoveInstallerService'){throw 'MSI uninstall must use native commit-phase owned cleanup from the retained bridge with no rollback on cleanup failure'}
    $removeSetter="SELECT ``Type``, ``Source``, ``Target`` FROM ``CustomAction`` WHERE ``Action``='SetDevourRemoveService'"
    if((Get-MsiSingleField $Database $removeSetter 1 -Integer) -ne 51 -or (Get-MsiSingleField $Database $removeSetter 2) -cne 'DevourRemoveService' -or (Get-MsiSingleField $Database $removeSetter 3) -cne '[DevourInstallAttempt]'){throw 'MSI uninstall accepts an arbitrary script path or loses its original attempt'}
    if((Get-MsiSingleField $Database $commit 1 -Integer) -ne 3585 -or (Get-MsiSingleField $Database $commit 2) -cne 'DevourMsiGuardBinary' -or (Get-MsiSingleField $Database $commit 3) -cne 'DevourCommitInstallerTransaction'){throw 'MSI terminal success must use the pinned retained-transaction SYSTEM commit action'}
    $rollback="SELECT ``Type``, ``Source``, ``Target`` FROM ``CustomAction`` WHERE ``Action``='DevourRollbackInstallerTransaction'"
    if((Get-MsiSingleField $Database $rollback 1 -Integer) -ne 3329 -or (Get-MsiSingleField $Database $rollback 2) -cne 'DevourMsiGuardBinary' -or (Get-MsiSingleField $Database $rollback 3) -cne 'DevourRollbackInstallerTransaction'){throw 'MSI private transaction lacks a checked SYSTEM rollback action'}
    $rollbackSetter="SELECT ``Type``, ``Source``, ``Target`` FROM ``CustomAction`` WHERE ``Action``='SetDevourRollbackInstallerTransaction'"
    if((Get-MsiSingleField $Database $rollbackSetter 1 -Integer) -ne 51 -or (Get-MsiSingleField $Database $rollbackSetter 2) -cne 'DevourRollbackInstallerTransaction' -or (Get-MsiSingleField $Database $rollbackSetter 3) -cne '[DevourInstallAttempt]'){throw 'MSI rollback may accept a caller path or lose its immutable attempt binding'}
    $rollbackSequence=Get-MsiSingleField $Database "SELECT ``Sequence`` FROM ``InstallExecuteSequence`` WHERE ``Action``='DevourRollbackInstallerTransaction'" 1 -Integer
    $rollbackSetterSequence=Get-MsiSingleField $Database "SELECT ``Sequence`` FROM ``InstallExecuteSequence`` WHERE ``Action``='SetDevourRollbackInstallerTransaction'" 1 -Integer
    $filesSequence=Get-MsiSingleField $Database "SELECT ``Sequence`` FROM ``InstallExecuteSequence`` WHERE ``Action``='InstallFiles'" 1 -Integer
    $initializeSequence=Get-MsiSingleField $Database "SELECT ``Sequence`` FROM ``InstallExecuteSequence`` WHERE ``Action``='InstallInitialize'" 1 -Integer
    if($rollbackSetterSequence -ge $rollbackSequence -or $rollbackSequence -ge $filesSequence -or $rollbackSequence -le $initializeSequence){throw 'MSI compensation must be registered inside the transaction before InstallFiles so file rollback runs first'}
    $rollbackCondition=Get-MsiSingleField $Database "SELECT ``Condition`` FROM ``InstallExecuteSequence`` WHERE ``Action``='DevourRollbackInstallerTransaction'" 1
    $commitCondition=Get-MsiSingleField $Database "SELECT ``Condition`` FROM ``InstallExecuteSequence`` WHERE ``Action``='DevourCommitInstallSuccess'" 1
    if($rollbackCondition -cne $commitCondition){throw 'MSI private tuple commit and rollback paths disagree'}
    foreach($action in @('SetDevourStageRelocation','DevourStageRelocationOpenVpn','SetDevourProvisionService','DevourProvisionServiceOpenVpn')){
        $command=Get-MsiSingleField $Database ("SELECT ``Target`` FROM ``CustomAction`` WHERE ``Action``='$action'") 1
        if($command -cnotmatch ' -DeferInstallSuccess ' -or $command.Contains('-MsiCommitInstallSuccess')){throw 'MSI deferred provisioning can publish premature terminal success'}
        if(-not $command.Contains(' [DevourSetupLaunchOption] ')){throw 'MSI loses the validated Setup/standalone launch owner before prepared resume'}
    }
    $commitSetter="SELECT ``Type``, ``Source``, ``Target`` FROM ``CustomAction`` WHERE ``Action``='SetDevourCommitInstallSuccess'"
    if((Get-MsiSingleField $Database $commitSetter 1 -Integer) -ne 51 -or (Get-MsiSingleField $Database $commitSetter 2) -cne 'DevourCommitInstallSuccess'){throw 'MSI commit CustomActionData source invalid'}
    $commitCommand=Get-MsiSingleField $Database $commitSetter 3
    $expectedCommit='[DevourInstallAttempt]'
    if($commitCommand -cne $expectedCommit){throw 'MSI native commit lost its original attempt-only binding'}
}

function Assert-DevourMsiSelectiveFileTables {
    param($Database,[string]$ProductVersion)
    foreach($table in @('InstallUISequence','InstallExecuteSequence')){
        $mode=Get-MsiSingleField $Database ("SELECT ``Sequence`` FROM ``$table`` WHERE ``Action``='DevourSelectUpgradeFileMode'") 1 -Integer
        $cost=Get-MsiSingleField $Database ("SELECT ``Sequence`` FROM ``$table`` WHERE ``Action``='CostInitialize'") 1 -Integer
        if($mode -ge $cost){throw 'MSI upgrade file mode is decided after costing'}
    }
    $selectMode="SELECT ``Type``, ``Source``, ``Target`` FROM ``CustomAction`` WHERE ``Action``='DevourSelectUpgradeFileMode'"
    if((Get-MsiSingleField $Database $selectMode 1 -Integer) -ne 51 -or
        (Get-MsiSingleField $Database $selectMode 2) -cne 'REINSTALLMODE' -or
        (Get-MsiSingleField $Database $selectMode 3) -cne 'omus' -or
        (Get-MsiRowCount $Database "SELECT * FROM ``CustomAction`` WHERE ``Action``='DevourForceCurrentPayload'") -ne 0){
        throw 'MSI must use selective file replacement for upgrades'
    }
    $scripts=@('CM_FP_install_devour.ps1','CM_FP_provision_agent.ps1','CM_FP_devour_user_account.ps1',
        'CM_FP_devour_install_diagnostics.ps1','CM_FP_devour_installer_native.ps1')
    foreach($file in $scripts){
        if((Get-MsiSingleField $Database ("SELECT ``Version`` FROM ``File`` WHERE ``File``='$file'") 1) -cne "$ProductVersion.0" -or
            (Get-MsiRowCount $Database ("SELECT * FROM ``MsiFileHash`` WHERE ``File_``='$file'")) -ne 0){
            throw "MSI cached action script '$file' has lost its replacement version"
        }
    }
    $releaseBinaries=@('CM_FP_bin.Devour.exe','CM_FP_bin.devour_cli.exe','CM_FP_bin.devour_vpn_agent.exe',
        'CM_FP_bin.devour_update_verifier.exe','CM_FP_install_support.devour_msi_guard.dll',
        'CM_FP_DevourInstallerNative.dll')
    foreach($file in $releaseBinaries){
        if((Get-MsiSingleField $Database ("SELECT ``Version`` FROM ``File`` WHERE ``File``='$file'") 1) -cne "$ProductVersion.0"){
            throw "MSI release binary '$file' has lost its replacement version"
        }
    }
}

function Assert-DevourMsiWordingTables {
    param([Parameter(Mandatory = $true)] $Database)
    # Generic related-product Update requires no UI AppSearch; same-package
    # Repair/Remove comes from the pinned WixUI maintenance dialog.
    $installButtonText = Get-MsiSingleField $database `
        "SELECT ``Text`` FROM ``Control`` WHERE ``Dialog_``='WelcomeEulaDlg' AND ``Control``='Install'" 1
    $welcomeHeadingText = Get-MsiSingleField $database `
        "SELECT ``Text`` FROM ``Control`` WHERE ``Dialog_``='WelcomeEulaDlg' AND ``Control``='Title'" 1
    $welcomeCaption = Get-MsiSingleField $database `
        "SELECT ``Title`` FROM ``Dialog`` WHERE ``Dialog``='WelcomeEulaDlg'" 1
    $updateButtonTarget = Get-MsiSingleField $database `
        "SELECT ``Target`` FROM ``CustomAction`` WHERE ``Action``='DevourButtonUpdate'" 1
    $updateButtonCondition = Get-MsiSingleField $database `
        "SELECT ``Condition`` FROM ``InstallUISequence`` WHERE ``Action``='DevourButtonUpdate'" 1
    $removeButtonText = Get-MsiSingleField $database `
        "SELECT ``Text`` FROM ``Control`` WHERE ``Dialog_``='MaintenanceTypeDlg' AND ``Control``='RemoveButton'" 1
    $repairButtonText = Get-MsiSingleField $database `
        "SELECT ``Text`` FROM ``Control`` WHERE ``Dialog_``='MaintenanceTypeDlg' AND ``Control``='RepairButton'" 1
    if ($installButtonText -cne '[DEVOUR_INSTALL_BUTTON]' -or
        -not $welcomeHeadingText.EndsWith('[DEVOUR_WELCOME_HEADING]') -or
        $welcomeCaption -cne '[DEVOUR_SETUP_CAPTION]' -or
        (Get-MsiProperty $database 'DEVOUR_INSTALL_BUTTON') -cne '&Install' -or
        $updateButtonTarget -cne '&Update' -or
        $updateButtonCondition -cne 'WIX_UPGRADE_DETECTED' -or
        [string]::IsNullOrEmpty($repairButtonText) -or
        [string]::IsNullOrEmpty($removeButtonText) -or
        (Get-MsiRowCount $database "SELECT * FROM ``CustomAction`` WHERE ``Action``='DevourButtonReinstall'") -ne 0 -or
        (Get-MsiRowCount $database "SELECT * FROM ``RegLocator`` WHERE ``Signature_``='DevourInstalledVersionSearch'") -ne 0 -or
        (Get-MsiRowCount $database "SELECT * FROM ``Property`` WHERE ``Property``='DEVOUR_INSTALLED_VERSION'") -ne 0) {
        throw 'MSI lost the update/repair wording or the maintenance Remove choice.'
    }

}

function Get-MsiSingleField {
    param(
        [Parameter(Mandatory = $true)] $Database,
        [Parameter(Mandatory = $true)][string] $Query,
        [Parameter(Mandatory = $true)][int] $FieldIndex,
        [switch] $Integer
    )

    $view = $null
    $record = $null
    try {
        $view = $Database.GetType().InvokeMember(
            'OpenView',
            [Reflection.BindingFlags]::InvokeMethod,
            $null,
            $Database,
            @($Query))
        $view.GetType().InvokeMember(
            'Execute',
            [Reflection.BindingFlags]::InvokeMethod,
            $null,
            $view,
            $null) | Out-Null
        $record = $view.GetType().InvokeMember(
            'Fetch',
            [Reflection.BindingFlags]::InvokeMethod,
            $null,
            $view,
            $null)
        if ($null -eq $record) {
            throw "Required MSI row is unavailable for query: $Query"
        }
        $fieldName = if ($Integer) { 'IntegerData' } else { 'StringData' }
        return $record.GetType().InvokeMember(
            $fieldName,
            [Reflection.BindingFlags]::GetProperty,
            $null,
            $record,
            @($FieldIndex))
    }
    finally {
        if ($null -ne $record) {
            [void] [Runtime.InteropServices.Marshal]::FinalReleaseComObject($record)
        }
        if ($null -ne $view) {
            try {
                $view.GetType().InvokeMember(
                    'Close',
                    [Reflection.BindingFlags]::InvokeMethod,
                    $null,
                    $view,
                    $null) | Out-Null
            }
            finally {
                [void] [Runtime.InteropServices.Marshal]::FinalReleaseComObject($view)
            }
        }
    }
}

Add-Type -AssemblyName System.IO.Compression.FileSystem

$sourceRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$buildRoot = Resolve-RequiredDirectory $BuildDirectory 'configured Windows build directory'
$cpackConfig = Resolve-RequiredLeaf `
    (Join-Path $buildRoot 'CPackConfig.cmake') `
    'Windows CPack configuration'
$wixRootPath = Resolve-RequiredDirectory $WixRoot 'pinned WiX root'
$wixExtensionsPath = Resolve-RequiredDirectory `
    $WixExtensionsRoot `
    'pinned WiX extensions root'
$wixExecutable = Resolve-RequiredLeaf `
    (Join-Path $wixRootPath 'wix.exe') `
    'pinned WiX executable'
$providedWixHash = $ExpectedWixExecutableSha256.ToLowerInvariant()
if ($providedWixHash -cne $pinnedWixExecutableSha256) {
    throw 'Requested WiX executable SHA-256 does not match the repository pin.'
}
$wixHash = Get-Sha256 $wixExecutable
if ($wixHash -cne $pinnedWixExecutableSha256) {
    throw 'Pinned WiX executable SHA-256 mismatch.'
}
$wixVersionOutput = @(& $wixExecutable --version 2>&1)
if ($LASTEXITCODE -ne 0 -or $wixVersionOutput.Count -ne 1 -or
    ([string] $wixVersionOutput[0]).Trim() -cne $expectedWixVersion) {
    throw "Pinned WiX version mismatch; expected $expectedWixVersion."
}
$uiExtensions = @(Get-ChildItem -LiteralPath $wixExtensionsPath -Recurse -Force -File |
    Where-Object { $_.Name -ceq 'WixToolset.UI.wixext.dll' })
if ($uiExtensions.Count -ne 1) {
    throw 'Pinned WiX extensions root must contain exactly one UI extension DLL.'
}
$providedUiExtensionHash = $ExpectedWixUiExtensionSha256.ToLowerInvariant()
if ($providedUiExtensionHash -cne $pinnedWixUiExtensionSha256) {
    throw 'Requested WiX UI extension SHA-256 does not match the repository pin.'
}
if ((Get-Sha256 $uiExtensions[0].FullName) -cne
    $pinnedWixUiExtensionSha256) {
    throw 'Pinned WiX UI extension SHA-256 mismatch.'
}
# WixQuietExec runs the service provisioning without a console window.
$utilExtensions = @(Get-ChildItem -LiteralPath $wixExtensionsPath -Recurse -Force -File |
    Where-Object { $_.Name -ceq 'WixToolset.Util.wixext.dll' })
if ($utilExtensions.Count -ne 1 -or
    (Get-Sha256 $utilExtensions[0].FullName) -cne $pinnedWixUtilExtensionSha256) {
    throw 'Pinned WiX Util extension is missing or its SHA-256 does not match.'
}

$cpackText = Get-Content -LiteralPath $cpackConfig -Raw -Encoding utf8
$packageFileName = Get-CpackString $cpackText 'CPACK_PACKAGE_FILE_NAME'
$packageVersion = Get-CpackString $cpackText 'CPACK_PACKAGE_VERSION'
if ($packageFileName -cne "Devour-$packageVersion-Windows-AMD64") {
    throw 'Configured Windows CPack package identity is not the release AMD64 identity.'
}
$unsignedZipCandidate = if ([string]::IsNullOrWhiteSpace($AuditedZipPath)) {
    Join-Path $buildRoot "$packageFileName.zip"
} else {
    $AuditedZipPath
}
$unsignedZip = Resolve-RequiredLeaf `
    $unsignedZipCandidate `
    'audited unsigned Windows ZIP'
$unsignedZipHash = Get-Sha256 $unsignedZip
if ($unsignedZipHash -cne $ExpectedUnsignedZipSha256.ToLowerInvariant()) {
    throw 'Audited unsigned Windows ZIP SHA-256 changed before MSI handoff.'
}
Assert-Sha256Sidecar $unsignedZip $unsignedZipHash

if ($SkipSecurityVerdictForLocalTest) {
    if (-not [string]::IsNullOrWhiteSpace($SecuritySummaryPath)) {
        throw 'Pass either -SecuritySummaryPath or -SkipSecurityVerdictForLocalTest, not both.'
    }
    $securitySummaryName = $null
    $securitySummaryHash = $null
    $securityVerdict = 'NOT_SCANNED_LOCAL_TEST_ONLY'
    Write-Warning 'The input ZIP has NOT passed the release security scan. This MSI is for local install testing only.'
}
else {
    if ([string]::IsNullOrWhiteSpace($SecuritySummaryPath)) {
        throw 'A release MSI requires -SecuritySummaryPath for the exact audited ZIP.'
    }
    $securitySummary = Resolve-RequiredLeaf `
        $SecuritySummaryPath `
        'audited Windows security summary'
    $securitySummaryHash = Get-Sha256 $securitySummary
    Assert-Sha256Sidecar $securitySummary $securitySummaryHash
    $security = Get-Content -LiteralPath $securitySummary -Raw -Encoding utf8 |
        ConvertFrom-Json
    if ($security.schema -cne 'devour.release-security.v1' -or
        $security.verdict -cne 'PASS_NO_FINDINGS_AT_OR_ABOVE_THRESHOLD' -or
        $security.artifact -cne [IO.Path]::GetFileName($unsignedZip) -or
        $security.artifactSha256 -cne $unsignedZipHash) {
        throw 'Security summary does not accept the exact audited Windows ZIP.'
    }
    $securitySummaryName = [IO.Path]::GetFileName($securitySummary)
    $securityVerdict = $security.verdict
}

$outputRoot = [IO.Path]::GetFullPath($OutputDirectory)
if ($outputRoot -in @(
        [IO.Path]::GetPathRoot($outputRoot),
        [Environment]::GetFolderPath('UserProfile'),
        $sourceRoot)) {
    throw 'Refusing an unsafe Windows MSI output directory.'
}
[IO.Directory]::CreateDirectory($outputRoot) | Out-Null
$finalMsi = Join-Path $outputRoot "$packageFileName.msi"
$proofPath = Join-Path $outputRoot "$packageFileName.windows-msi-proof.json"
foreach ($output in @($finalMsi, "$finalMsi.sha256", $proofPath, "$proofPath.sha256")) {
    if (Test-Path -LiteralPath $output) {
        throw "Refusing to overwrite existing MSI handoff output '$output'."
    }
}

$cpackExecutable = Resolve-CpackExecutable $buildRoot
$vsDevCmd = Import-VsDevEnvironment
$env:WIX = $wixRootPath
$env:WIX_EXTENSIONS = $wixExtensionsPath
$windowsAppIcon = Resolve-RequiredLeaf `
    (Join-Path $sourceRoot 'app\windows\Devour.ico') `
    'Windows application icon'
$desktopShortcutWix = Resolve-RequiredLeaf `
    (Join-Path $sourceRoot 'packaging\windows\devour-desktop-shortcut.wxs') `
    'Windows desktop shortcut WiX source'
$rootGuardWix = Resolve-RequiredLeaf (Join-Path $sourceRoot 'packaging\windows\devour-root-guard.wxs') 'Shared native MSI root guard authoring'
$rootGuardDll = Resolve-RequiredLeaf (Join-Path $buildRoot 'devour_msi_guard.dll') 'Built query/report-only MSI guard'
$wixTemplate = Resolve-RequiredLeaf `
    (Join-Path $sourceRoot 'packaging\windows\devour-wix-template.in') `
    'Windows transactional relocation WiX template'
$desktopShortcutPatch = Resolve-RequiredLeaf `
    (Join-Path $sourceRoot 'packaging\windows\devour-desktop-shortcut-patch.xml') `
    'Windows desktop shortcut WiX patch'
$installerStrings = Resolve-RequiredLeaf `
    (Join-Path $sourceRoot 'packaging\windows\devour-installer-en-us.wxl') `
    'Windows installer update/repair wording'

$scratchParent = Join-Path $sourceRoot 'out\.msi'
[IO.Directory]::CreateDirectory($scratchParent) | Out-Null
$scratchRoot = Join-Path $scratchParent ([Guid]::NewGuid().ToString('N').Substring(0, 16))
# Exclusive creation keeps the short random name safe even on a collision.
New-Item -ItemType Directory -Path $scratchRoot -ErrorAction Stop | Out-Null
$packageStaging = Join-Path $scratchRoot 'p'
$msiExtraction = Join-Path $scratchRoot 'msi'
$zipExtraction = Join-Path $scratchRoot 'zip'
[IO.Directory]::CreateDirectory($packageStaging) | Out-Null

$installer = $null
$database = $null
try {
    Expand-SafeZip $unsignedZip $zipExtraction
    $zipPayloadRoot = Resolve-SingleArchiveRoot $zipExtraction
    $zipFiles = Get-RelativeFileMap $zipPayloadRoot
    $repinPlan = @(Get-DevourMsiRepinPlan $sourceRoot $zipFiles)
    $repinPins = ($repinPlan | ForEach-Object { "$($_.Name):$($_.Sha256)" }) -join ','
    $optionalPatch = Join-Path $scratchRoot 'optional-engine-patch.xml'
    [IO.File]::WriteAllText($optionalPatch,
        (New-DevourOptionalMsiPatch ([IO.File]::ReadAllText($desktopShortcutPatch)) @($zipFiles.Keys) $repinPlan),
        [Text.UTF8Encoding]::new($false))
    Assert-WixStagePathLengths $unsignedZip (
        Join-Path $packageStaging '_CPack_Packages\win64\WIX')
    $cpackArguments = @(
        '--config', $cpackConfig,
        '-G', 'WIX',
        '-B', $packageStaging,
        '-D', 'CPACK_INCLUDE_TOPLEVEL_DIRECTORY=OFF',
        '-D', 'CPACK_PACKAGE_INSTALL_DIRECTORY=Devour',
        '-D', 'CPACK_WIX_VERSION=4',
        '-D', "CPACK_WIX_ROOT=$wixRootPath",
        '-D', "CPACK_WIX_UPGRADE_GUID=$expectedUpgradeCode",
        '-D', 'CPACK_WIX_INSTALL_SCOPE=perMachine',
        '-D', 'CPACK_WIX_ARCHITECTURE=x64',
        '-D', "CPACK_WIX_PRODUCT_ICON=$windowsAppIcon",
        '-D', 'CPACK_WIX_UI_REF=WixUI_Minimal',
        '-D', 'CPACK_WIX_EXTENSIONS=WixToolset.Util.wixext',
        '-D', "CPACK_WIX_EXTRA_SOURCES=$desktopShortcutWix;$rootGuardWix",
        '-D', "CPACK_WIX_TEMPLATE=$wixTemplate",
        '-D', "CPACK_WIX_PATCH_FILE=$optionalPatch",
        '-D', 'CPACK_WIX_CULTURES=en-US',
        '-D', "CPACK_WIX_BUILD_EXTRA_FLAGS=-loc;$installerStrings;-d;DevourGuardDirectory=Devour;-d;DevourGuardFile=provision-agent.ps1;-d;DevourGuardComponentGuid=BF36405B-D4EA-5D98-B199-AA1397335B27;-d;DevourPackageFileVersion=$packageVersion.0;-d;DevourMsiGuardDll=$rootGuardDll"
    )
    if ($repinPlan.Count -gt 0) {
        $cpackArguments += @('-D', "CPACK_WIX_PROPERTY_DevourRepinPins=$repinPins")
    }
    $cpackOutput = @(& $cpackExecutable @cpackArguments 2>&1)
    $cpackExitCode = $LASTEXITCODE
    $cpackTextOutput = $cpackOutput | Out-String
    $wixDiagnostics = ''
    if ($cpackExitCode -ne 0) {
        $wixDiagnostics = Get-WixFailureDiagnostics (
            Join-Path $packageStaging '_CPack_Packages\win64\WIX\wix.log')
    }
    if ($cpackTextOutput -match 'WIX7015' -or $wixDiagnostics -match 'WIX7015') {
        throw 'WiX requires external license acceptance (WIX7015); MSI handoff remains gated.'
    }
    if ($cpackExitCode -ne 0) {
        throw "CPack WiX generation failed with exit code $cpackExitCode.`n$wixDiagnostics`n$cpackTextOutput"
    }

    $stagedMsi = Resolve-RequiredLeaf `
        (Join-Path $packageStaging "$packageFileName.msi") `
        'generated unsigned Windows MSI'
    $signature = Get-AuthenticodeSignature -LiteralPath $stagedMsi
    if ($signature.Status.ToString() -cne 'NotSigned') {
        throw 'MSI handoff accepts only an explicitly unsigned MSI input.'
    }

    $msiFiles = Get-DevourOfflineMsiFileMap $stagedMsi $msiExtraction $wixExecutable
    if ($zipFiles.Count -ne $msiFiles.Count) {
        throw 'MSI and audited ZIP payload file counts differ.'
    }
    foreach ($relative in $zipFiles.Keys) {
        if (-not $msiFiles.ContainsKey($relative)) {
            throw "MSI is missing audited ZIP payload file '$relative'."
        }
        $zipFile = $zipFiles[$relative]
        $msiFile = $msiFiles[$relative]
        if ($zipFile.length -ne $msiFile.length -or
            $zipFile.sha256 -cne $msiFile.sha256) {
            throw "MSI changed audited ZIP payload file '$relative' (ZIP length/hash $($zipFile.length)/$($zipFile.sha256), MSI length/hash $($msiFile.length)/$($msiFile.sha256))."
        }
    }

    $installer = New-Object -ComObject WindowsInstaller.Installer
    $database = $installer.GetType().InvokeMember(
        'OpenDatabase',
        [Reflection.BindingFlags]::InvokeMethod,
        $null,
        $installer,
        @($stagedMsi, 0))
    $properties = [ordered]@{
        UpgradeCode = Get-MsiProperty $database 'UpgradeCode'
        ProductCode = Get-MsiProperty $database 'ProductCode'
        ProductVersion = Get-MsiProperty $database 'ProductVersion'
        ALLUSERS = Get-MsiProperty $database 'ALLUSERS'
        Manufacturer = Get-MsiProperty $database 'Manufacturer'
        ProductName = Get-MsiProperty $database 'ProductName'
    }
    if ($properties.UpgradeCode.Trim('{}').ToUpperInvariant() -cne
        $expectedUpgradeCode -or
        $properties.ProductCode -notmatch
            '^[{][0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}[}]$' -or
        $properties.ProductVersion -cne $packageVersion -or
        $properties.ALLUSERS -cne '1' -or
        $properties.Manufacturer -cne 'Devour' -or
        $properties.ProductName -cne 'Devour') {
        throw 'MSI identity, upgrade, architecture, or per-machine metadata is invalid.'
    }
    # Prove the generated sequence, not only template text. Cached .46 cleanup
    # sees current files and a retained protected recovery bridge before it runs.
    Assert-DevourMsiCanonicalRootTables $database
    Assert-DevourMsiSelectiveFileTables $database $packageVersion
    Assert-DevourMsiRepinTables $database $repinPlan $repinPins
    Assert-DevourMsiOptionalFileTables $database $msiFiles
    Assert-DevourMsiUninstallCleanupTables $database
    $sequence = @{}
    foreach ($action in @('InstallFiles',
            'DevourStageRelocation','InstallExecute','RemoveExistingProducts',
            'DevourProvisionService','DevourCommitInstallSuccess','InstallFinalize')) {
        $sequence[$action] = Get-MsiSingleField $database `
            ("SELECT ``Sequence`` FROM ``InstallExecuteSequence`` WHERE ``Action``='$action'") 1 -Integer
    }
    if (-not ($sequence.InstallFiles -lt $sequence.DevourStageRelocation -and
            $sequence.DevourStageRelocation -lt $sequence.InstallExecute -and
            $sequence.InstallExecute -lt $sequence.RemoveExistingProducts -and
            $sequence.RemoveExistingProducts -lt $sequence.DevourProvisionService -and
            $sequence.DevourProvisionService -lt $sequence.DevourCommitInstallSuccess -and
            $sequence.DevourCommitInstallSuccess -lt $sequence.InstallFinalize)) {
        throw 'MSI lost transactional current-payload relocation ordering'
    }
    # Stable critical components/keypaths are shared by accepted .45/.46 MSI.
    $identityMismatches = @()
    foreach ($component in @(
            @('CM_CP_provision_agent.ps1','{BF36405B-D4EA-5D98-B199-AA1397335B27}','CM_FP_provision_agent.ps1'),
            @('CM_CP_install_devour.ps1','{19068140-8D51-5699-8F38-651980DC5622}','CM_FP_install_devour.ps1'),
            @('CM_CP_bin.devour_vpn_agent.exe','{85EA3811-A285-5418-99CD-0ACA452E4F9C}','CM_FP_bin.devour_vpn_agent.exe'))) {
        $query="SELECT ``ComponentId``, ``KeyPath`` FROM ``Component`` WHERE ``Component``='$($component[0])'"
        $actualComponentId = Get-MsiSingleField $database $query 1
        $actualKeyPath = Get-MsiSingleField $database $query 2
        if ($actualComponentId -cne $component[1] -or $actualKeyPath -cne $component[2]) {
            $identityMismatches += "$($component[0]) is $actualComponentId / $actualKeyPath"
        }
    }
    if ($identityMismatches.Count -ne 0) {
        throw ('MSI changed critical legacy shared component identity: ' + ($identityMismatches -join '; '))
    }
    $shortcutFeatureQuery =
        "SELECT ``Feature_Parent``, ``Level`` FROM ``Feature`` WHERE ``Feature``='DevourDesktopShortcutFeature'"
    $shortcutParent = Get-MsiSingleField $database $shortcutFeatureQuery 1
    $shortcutLevel = Get-MsiSingleField $database $shortcutFeatureQuery 2 -Integer
    $shortcutQuery =
        "SELECT ``Directory_``, ``Target``, ``Icon_`` FROM ``Shortcut`` WHERE ``Shortcut``='DevourDesktopShortcut'"
    $shortcutDirectory = Get-MsiSingleField $database $shortcutQuery 1
    $shortcutTarget = Get-MsiSingleField $database $shortcutQuery 2
    $shortcutIcon = Get-MsiSingleField $database $shortcutQuery 3
    $startMenuQuery =
        "SELECT ``Directory_``, ``Target``, ``Icon_`` FROM ``Shortcut`` WHERE ``Shortcut``='DevourStartMenuShortcut'"
    $startMenuDirectory = Get-MsiSingleField $database $startMenuQuery 1
    $startMenuTarget = Get-MsiSingleField $database $startMenuQuery 2
    $startMenuIcon = Get-MsiSingleField $database $startMenuQuery 3
    if ($shortcutParent -cne 'ProductFeature' -or
        $shortcutLevel -ne 1 -or
        $shortcutDirectory -cne 'DesktopFolder' -or
        $shortcutTarget -cne '[INSTALL_ROOT]bin\Devour.exe' -or
        $shortcutIcon -cne 'ProductIcon.ico' -or
        $startMenuDirectory -cne 'ProgramMenuFolder' -or
        $startMenuTarget -cne '[INSTALL_ROOT]bin\Devour.exe' -or
        $startMenuIcon -cne 'ProductIcon.ico' -or
        (Get-MsiProperty $database 'ARPPRODUCTICON') -cne 'ProductIcon.ico') {
        throw 'MSI omitted or changed the desktop or Start menu shortcut or product icon.'
    }
    Assert-DevourMsiWordingTables $database

    Copy-Item -LiteralPath $stagedMsi -Destination $finalMsi
    $msiHash = Get-Sha256 $finalMsi
    Write-Sha256Sidecar $finalMsi $msiHash
    $proof = [ordered]@{
        schema = $proofSchema
        verdict = $proofVerdict
        inputZip = [IO.Path]::GetFileName($unsignedZip)
        inputZipSha256 = $unsignedZipHash
        securitySummary = $securitySummaryName
        securitySummarySha256 = $securitySummaryHash
        securityVerdict = $securityVerdict
        outputMsi = [IO.Path]::GetFileName($finalMsi)
        outputMsiSha256 = $msiHash
        outputMsiBytes = (Get-Item -LiteralPath $finalMsi).Length
        signatureStatus = $signature.Status.ToString()
        wix = [ordered]@{
            version = $expectedWixVersion
            executableSha256 = $wixHash
            uiExtensionSha256 = Get-Sha256 $uiExtensions[0].FullName
            utilExtensionSha256 = Get-Sha256 $utilExtensions[0].FullName
        }
        msi = [ordered]@{
            upgradeCode = $properties.UpgradeCode
            productCode = $properties.ProductCode
            productVersion = $properties.ProductVersion
            allUsers = $properties.ALLUSERS
            manufacturer = $properties.Manufacturer
            productName = $properties.ProductName
            architecture = 'x64'
            installScope = 'perMachine'
            packageInstallDirectory = 'Devour'
            desktopShortcutFeature = 'DevourDesktopShortcutFeature'
            desktopShortcutLevel = $shortcutLevel
            desktopShortcutTarget = $shortcutTarget
            startMenuShortcutTarget = $startMenuTarget
        }
        payload = [ordered]@{
            fileCount = $zipFiles.Count
            comparison = 'EXACT_RELATIVE_PATH_LENGTH_AND_SHA256_MATCH'
            offlineExtraction = 'pinned WiX decompile -sui; no MSI execution'
            optionalBinaryPolicy = 'EXPLICIT_OPTIONAL_PROTOCOL_BINARIES_NONVITAL_ALL_OTHER_FILES_VITAL'
        }
        limitations = @(
            'MSI_NOT_AUTHENTICODE_SIGNED',
            'NO_MACHINE_INSTALL_OR_UNINSTALL_EXECUTED',
            'NO_WINDOWS_SERVICE_LIFECYCLE_ACCEPTANCE_EXECUTED'
        ) + @(if ($SkipSecurityVerdictForLocalTest) { 'INPUT_ZIP_NOT_SECURITY_SCANNED' })
        tools = [ordered]@{
            cpack = $cpackExecutable
            visualStudioDeveloperEnvironment = $vsDevCmd
        }
    }
    [IO.File]::WriteAllText(
        $proofPath,
        (($proof | ConvertTo-Json -Depth 8) + "`n"),
        [Text.UTF8Encoding]::new($false))
    Write-Sha256Sidecar $proofPath (Get-Sha256 $proofPath)

    Write-Output 'RBMSI001 PASS: pinned WiX 4 toolchain and extension accepted'
    if ($SkipSecurityVerdictForLocalTest) {
        Write-Output 'RBMSI002 SKIPPED: input ZIP NOT security scanned; local install testing only'
    }
    else {
        Write-Output 'RBMSI002 PASS: exact ZIP security verdict bound before MSI generation'
    }
    Write-Output 'RBMSI003 PASS: MSI administrative payload equals audited ZIP payload'
    Write-Output 'RBMSI004 PASS: per-machine x64 identity and stable upgrade metadata accepted'
    Write-Output 'RBMSI005 PASS: unsigned MSI and scoped non-lifecycle proof emitted'
    Write-Output 'RBMSI006 PASS: first page says Update/Repair over an installed version; maintenance keeps Repair and Remove'
    Write-Output 'RBMSI007 PASS: only named optional protocol binaries are non-vital; all core files remain vital; transaction cleanup is a fixed SYSTEM commit action'
}
finally {
    if ($null -ne $database) {
        [void] [Runtime.InteropServices.Marshal]::FinalReleaseComObject($database)
    }
    if ($null -ne $installer) {
        [void] [Runtime.InteropServices.Marshal]::FinalReleaseComObject($installer)
    }
    if (Test-Path -LiteralPath $scratchRoot -PathType Container) {
        $resolvedScratch = [IO.Path]::GetFullPath($scratchRoot)
        $scratchPrefix = [IO.Path]::GetFullPath($scratchParent).TrimEnd('\', '/') +
            [IO.Path]::DirectorySeparatorChar
        if (-not $resolvedScratch.StartsWith(
                $scratchPrefix,
                [StringComparison]::OrdinalIgnoreCase)) {
            throw 'Refusing to clean an unsafe Windows MSI scratch directory.'
        }
        Remove-Item -LiteralPath $resolvedScratch -Recurse -Force
    }
}
