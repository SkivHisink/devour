[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$SdkRoot,

    [Parameter(Mandatory = $true)]
    [string]$JavaHome,

    [Parameter(Mandatory = $true)]
    [string]$UnsignedApk,

    [Parameter(Mandatory = $true)]
    [string]$GeneratedAndroidProject,

    [Parameter(Mandatory = $true)]
    [string]$OpenVpnServerExecutable,

    [Parameter(Mandatory = $true)]
    [string]$OpenVpnServerManifest,

    [string]$OutputRoot = "",

    [string]$Serial = "",

    [ValidateRange(5554, 5682)]
    [int]$EmulatorPort = 5580,

    [switch]$ReplaceInstalledPackage,

    [switch]$CleanupInstalledPackage,

    [switch]$KeepOwnedEmulator
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$contract = "RBAT0001"
$targetPackage = "app.devour.client"
$acceptanceActivity =
    "app.devour.client.DevourEmulatorAcceptanceActivity"
$sourceEpoch = 1786233600
$expectedApi = "36"
$expectedAbi = "x86_64"
$expectedBuildTools = "36.0.0"
$expectedEmulatorVersion = "37.1.11"
$expectedSystemImageRevision = "2"
$wireGuardHostPort = 41821
$wireGuardHandshakeBytesExpected = 148
$amneziaWireGuardHostPort = 41822
$amneziaWireGuardInitiationPadding = 16
$amneziaWireGuardHandshakeBytesExpected = 164
$amneziaWireGuardInitiationHeader = [byte[]](0x44, 0x33, 0x22, 0x11)
$xrayHostPort = 41823
$hysteria2HostPort = 41824
$openVpnHostPort = 41825
$openVpnConnectedHostPort = 41826
$minimumXrayClientHelloBytes = 5
$minimumHysteria2InitialBytes = 1200
$minimumOpenVpnDatagramBytes = 14
$verdict =
    "EMULATOR_WG_AWG_XRAY_HY2_OPENVPN_TUN_OUTBOUND_ONLY_NOT_PHYSICAL_DEVICE_OR_BIDIRECTIONAL_END_TO_END_ACCEPTED"
$requiredNativeLibraries = @(
    "libdevour-wg-go.so",
    "libdevour-awg-go.so",
    "libdevour-sing-box.so",
    "libdevour-openvpn3.so"
)

function Resolve-RequiredDirectory {
    param([string]$Path, [string]$Description)
    if (-not (Test-Path -LiteralPath $Path -PathType Container)) {
        throw "$contract ${Description} directory is missing: $Path"
    }
    return (Resolve-Path -LiteralPath $Path).Path
}

function Resolve-RequiredFile {
    param([string]$Path, [string]$Description)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "$contract ${Description} file is missing: $Path"
    }
    return (Resolve-Path -LiteralPath $Path).Path
}

function Invoke-Checked {
    param(
        [string]$Description,
        [string]$Executable,
        [string[]]$Arguments
    )
    $previousErrorActionPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = "Continue"
        $lines = @(& $Executable @Arguments 2>&1)
        $exitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $previousErrorActionPreference
    }
    if ($exitCode -ne 0) {
        foreach ($line in $lines) {
            Write-Host $line
        }
        throw "$contract $Description failed with exit code $exitCode"
    }
    return ($lines -join "`n")
}

function Get-Sha256 {
    param([string]$Path)
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Assert-ArchiveLibraries {
    param(
        [string]$ApkPath,
        [string]$CmakeExecutable,
        [string]$Description
    )
    $listing = Invoke-Checked `
        "$Description archive listing" `
        $CmakeExecutable `
        @("-E", "tar", "tf", $ApkPath)
    foreach ($library in $requiredNativeLibraries) {
        $expected = "lib/$expectedAbi/$library"
        if ($listing -notmatch [regex]::Escape($expected)) {
            throw "$contract $Description is missing $expected"
        }
    }
}

function Get-AdbOutput {
    param(
        [string]$Description,
        [string[]]$Arguments
    )
    $allArguments = @()
    if ($script:deviceSerial.Length -gt 0) {
        $allArguments += @("-s", $script:deviceSerial)
    }
    $allArguments += $Arguments

    # The Windows adb server is a separate, long-lived process and can be
    # restarted by SDK tooling or endpoint protection while an otherwise
    # healthy owned emulator keeps running. Retry only explicit transport or
    # daemon failures; command, application, and RBAT contract failures remain
    # fail-closed on their first observation.
    $maximumAttempts = 4
    $transientPattern =
        "daemon.*not running|cannot connect to daemon|" +
        "cannot connect to 127[.]0[.]0[.]1:5037|" +
        "connection attempt failed|device offline|protocol fault"
    $previousErrorActionPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = "Continue"
        for ($attempt = 1; $attempt -le $maximumAttempts; ++$attempt) {
            $lines = @(& $script:adb @allArguments 2>&1)
            $exitCode = $LASTEXITCODE
            if ($exitCode -eq 0) {
                return ($lines -join "`n")
            }

            $diagnostic = $lines -join "`n"
            if ($attempt -lt $maximumAttempts -and
                $diagnostic -match $transientPattern) {
                Write-Warning (
                    "$contract transient ADB failure during $Description; " +
                    "restarting the daemon and retrying " +
                    "($attempt/$maximumAttempts)")
                @(& $script:adb start-server 2>&1) | Out-Null
                Start-Sleep -Milliseconds (250 * $attempt)
                continue
            }

            foreach ($line in $lines) {
                Write-Host $line
            }
            throw "$contract $Description failed with exit code $exitCode"
        }
    }
    finally {
        $ErrorActionPreference = $previousErrorActionPreference
    }
}

function Remove-OwnedAvdHomeWithRetry {
    param(
        [string]$Path,
        [int]$TimeoutSeconds
    )

    $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
    do {
        Remove-Item `
            -LiteralPath $Path `
            -Recurse `
            -Force `
            -ErrorAction SilentlyContinue
        if (-not (Test-Path -LiteralPath $Path)) {
            return
        }
        Start-Sleep -Milliseconds 250
    } while ([DateTime]::UtcNow -lt $deadline)

    Write-Warning "$contract owned AVD cleanup timed out: $Path"
}

function Wait-ForDeviceBoot {
    param([int]$TimeoutSeconds)
    $previousErrorActionPreference = $ErrorActionPreference
    try {
        # ADB writes expected offline/transport diagnostics to stderr while a
        # fresh emulator is booting. The readiness decision is made from its
        # exit code and output instead of PowerShell's native-stderr wrapper.
        $ErrorActionPreference = "Continue"
        $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
        while ([DateTime]::UtcNow -lt $deadline) {
            $stateLines = @(
                & $script:adb -s $script:deviceSerial get-state 2>&1)
            $stateCode = $LASTEXITCODE
            $state = ($stateLines -join "`n").Trim()
            if ($stateCode -eq 0 -and $state -eq "device") {
                $bootLines = @(
                    & $script:adb -s $script:deviceSerial shell `
                        getprop sys.boot_completed 2>&1
                )
                $bootCode = $LASTEXITCODE
                if ($bootCode -eq 0 -and
                    ($bootLines -join "").Trim() -eq "1") {
                    return
                }
            }
            if ($script:ownedEmulatorProcess -and
                $script:ownedEmulatorProcess.HasExited) {
                throw "$contract emulator exited before boot completion"
            }
            Start-Sleep -Seconds 1
        }
        throw "$contract emulator did not boot within $TimeoutSeconds seconds"
    }
    finally {
        $ErrorActionPreference = $previousErrorActionPreference
    }
}

function Wait-ForLogPattern {
    param(
        [string]$Pattern,
        [int]$TimeoutMilliseconds
    )
    $deadline = [DateTime]::UtcNow.AddMilliseconds($TimeoutMilliseconds)
    $lastLog = ""
    while ([DateTime]::UtcNow -lt $deadline) {
        $lastLog = Get-AdbOutput `
            "read acceptance log" `
            @("shell", "logcat", "-d", "-v", "brief", "-s",
                "DevourAcceptance:I", "DevourUserspace:I", "*:S")
        if ($lastLog -match $Pattern) {
            return $lastLog
        }
        Start-Sleep -Milliseconds 100
    }
    throw "$contract timed out waiting for log pattern '$Pattern'"
}

function Get-OpenVpnManagementStatus {
    param(
        [int]$Port,
        [int]$TimeoutMilliseconds
    )
    $client = [Net.Sockets.TcpClient]::new()
    try {
        $connect = $client.ConnectAsync("127.0.0.1", $Port)
        if (-not $connect.Wait($TimeoutMilliseconds)) {
            throw "management connection timed out"
        }
        $stream = $client.GetStream()
        $stream.ReadTimeout = $TimeoutMilliseconds
        $stream.WriteTimeout = $TimeoutMilliseconds
        $reader = [IO.StreamReader]::new(
            $stream, [Text.Encoding]::ASCII, $false, 1024, $true)
        $writer = [IO.StreamWriter]::new(
            $stream, [Text.Encoding]::ASCII, 1024, $true)
        $writer.NewLine = "`n"
        $writer.AutoFlush = $true
        $greeting = $reader.ReadLine()
        if ($greeting -notmatch "OpenVPN Management Interface") {
            throw "invalid management greeting"
        }
        $writer.WriteLine("status 2")
        $lines = [Collections.Generic.List[string]]::new()
        while ($true) {
            $line = $reader.ReadLine()
            if ($null -eq $line) {
                throw "management status ended without END"
            }
            if ($line -eq "END") {
                break
            }
            $lines.Add($line)
        }
        $writer.WriteLine("quit")
        return ($lines -join "`n")
    }
    finally {
        $client.Close()
    }
}

function Stop-OpenVpnManagementServer {
    param(
        [int]$Port,
        [int]$TimeoutMilliseconds
    )
    $client = [Net.Sockets.TcpClient]::new()
    try {
        $connect = $client.ConnectAsync("127.0.0.1", $Port)
        if (-not $connect.Wait($TimeoutMilliseconds)) {
            return
        }
        $stream = $client.GetStream()
        $stream.ReadTimeout = $TimeoutMilliseconds
        $stream.WriteTimeout = $TimeoutMilliseconds
        $reader = [IO.StreamReader]::new(
            $stream, [Text.Encoding]::ASCII, $false, 1024, $true)
        $writer = [IO.StreamWriter]::new(
            $stream, [Text.Encoding]::ASCII, 1024, $true)
        $writer.NewLine = "`n"
        $writer.AutoFlush = $true
        if ($reader.ReadLine() -match "OpenVPN Management Interface") {
            $writer.WriteLine("signal SIGTERM")
        }
    }
    finally {
        $client.Close()
    }
}

$repositoryRoot = (Resolve-Path -LiteralPath `
        (Join-Path $PSScriptRoot "..")).Path
$sdk = Resolve-RequiredDirectory $SdkRoot "Android SDK"
$jdk = Resolve-RequiredDirectory $JavaHome "JDK"
$sourceApk = Resolve-RequiredFile $UnsignedApk "unsigned production APK"
$generatedProject = Resolve-RequiredDirectory `
    $GeneratedAndroidProject "generated Android project"
$openVpnServer = Resolve-RequiredFile `
    $OpenVpnServerExecutable "pinned OpenVPN test server"
$openVpnServerManifestPath = Resolve-RequiredFile `
    $OpenVpnServerManifest "pinned OpenVPN server manifest"
$acceptanceSource = Resolve-RequiredFile `
    (Join-Path $repositoryRoot `
        "tests/android/emulator/DevourEmulatorAcceptanceActivity.java") `
    "acceptance activity source"
$wireGuardFixtureSource = Resolve-RequiredFile `
    (Join-Path $repositoryRoot `
        "tests/android/emulator/DevourEmulatorWireGuardFixture.java") `
    "acceptance WireGuard fixture source"
$amneziaWireGuardFixtureSource = Resolve-RequiredFile `
    (Join-Path $repositoryRoot `
        "tests/android/emulator/DevourEmulatorAmneziaWireGuardFixture.java") `
    "acceptance AmneziaWG fixture source"
$userspaceFixtureSource = Resolve-RequiredFile `
    (Join-Path $repositoryRoot `
        "tests/android/emulator/DevourEmulatorUserspaceFixture.java") `
    "acceptance sing-box fixture source"
$openVpnFixtureSource = Resolve-RequiredFile `
    (Join-Path $repositoryRoot `
        "tests/android/emulator/DevourEmulatorOpenVpnFixture.java") `
    "acceptance OpenVPN fixture source"

$buildTools = Resolve-RequiredDirectory `
    (Join-Path $sdk "build-tools/$expectedBuildTools") `
    "Android Build Tools $expectedBuildTools"
$platform = Resolve-RequiredDirectory `
    (Join-Path $sdk "platforms/android-$expectedApi") `
    "Android API $expectedApi platform"
$systemImage = Resolve-RequiredDirectory `
    (Join-Path $sdk `
        "system-images/android-$expectedApi/default/$expectedAbi") `
    "Android API $expectedApi default $expectedAbi system image"

$aapt2 = Resolve-RequiredFile `
    (Join-Path $buildTools "aapt2.exe") "aapt2"
$apksigner = Resolve-RequiredFile `
    (Join-Path $buildTools "apksigner.bat") "apksigner"
$adb = Resolve-RequiredFile `
    (Join-Path $sdk "platform-tools/adb.exe") "adb"
$emulator = Resolve-RequiredFile `
    (Join-Path $sdk "emulator/emulator.exe") "Android emulator"
$emulatorCheck = Resolve-RequiredFile `
    (Join-Path $sdk "emulator/emulator-check.exe") "emulator check"
$avdManager = Resolve-RequiredFile `
    (Join-Path $sdk "cmdline-tools/latest/bin/avdmanager.bat") `
    "AVD manager"
$keytool = Resolve-RequiredFile `
    (Join-Path $jdk "bin/keytool.exe") "JDK keytool"
$javac = Resolve-RequiredFile `
    (Join-Path $jdk "bin/javac.exe") "JDK javac"
$java = Resolve-RequiredFile `
    (Join-Path $jdk "bin/java.exe") "JDK java"
$cmake = (Get-Command cmake -ErrorAction Stop).Source

$openVpnServerManifestObject = Get-Content `
    -LiteralPath $openVpnServerManifestPath -Raw | ConvertFrom-Json
if ($openVpnServerManifestObject.contract -ne "ROVPN001" -or
    $openVpnServerManifestObject.version -ne "2.7.5" -or
    $openVpnServerManifestObject.platform -ne "windows" -or
    $openVpnServerManifestObject.architecture -ne "amd64" -or
    $openVpnServerManifestObject.runtimePayload.'openvpn.exe'.bytes -ne
        (Get-Item -LiteralPath $openVpnServer).Length -or
    $openVpnServerManifestObject.runtimePayload.'openvpn.exe'.sha256 -ne
        (Get-Sha256 $openVpnServer)) {
    throw "$contract pinned OpenVPN test server identity mismatch"
}
$openVpnServerSignature = Get-AuthenticodeSignature `
    -LiteralPath $openVpnServer
if ($openVpnServerSignature.Status -ne "Valid" -or
    $openVpnServerSignature.SignerCertificate.Thumbprint -ne
        $openVpnServerManifestObject.runtimePayload.'openvpn.exe'.signerThumbprint) {
    throw "$contract pinned OpenVPN test server signature mismatch"
}
$openVpnServerVersion = Invoke-Checked `
    "pinned OpenVPN test server version" $openVpnServer @("--version")
if ($openVpnServerVersion -notmatch "OpenVPN 2[.]7[.]5" -or
    $openVpnServerVersion -notmatch "OpenSSL 3[.]6[.]3") {
    throw "$contract pinned OpenVPN test server version mismatch"
}

foreach ($requiredProjectPath in @(
        "AndroidManifest.xml",
        "build.gradle",
        "gradle.properties",
        "gradlew.bat",
        "local.properties",
        "assets",
        "gradle",
        "libs",
        "res",
        "src")) {
    $candidate = Join-Path $generatedProject $requiredProjectPath
    if (-not (Test-Path -LiteralPath $candidate)) {
        throw "$contract generated Android project is incomplete: $candidate"
    }
}

$emulatorVersionOutput = Invoke-Checked `
    "emulator version query" $emulator @("-version")
if ($emulatorVersionOutput -notmatch `
    "Android emulator version $([regex]::Escape($expectedEmulatorVersion))") {
    throw "$contract requires Android Emulator $expectedEmulatorVersion"
}
$systemImageProperties = Resolve-RequiredFile `
    (Join-Path $systemImage "source.properties") `
    "system image source properties"
$systemImageText = [IO.File]::ReadAllText($systemImageProperties)
if ($systemImageText -notmatch `
    "(?m)^Pkg[.]Revision\s*=\s*$([regex]::Escape($expectedSystemImageRevision))\s*$") {
    throw "$contract requires Android API $expectedApi default/$expectedAbi system image revision $expectedSystemImageRevision"
}

$sourceHashBefore = Get-Sha256 $sourceApk
$sourceBytes = (Get-Item -LiteralPath $sourceApk).Length
$sourceBadging = Invoke-Checked `
    "production APK identity audit" $aapt2 @("dump", "badging", $sourceApk)
if ($sourceBadging -notmatch "package: name='$([regex]::Escape($targetPackage))'" -or
    $sourceBadging -notmatch "targetSdkVersion:'$expectedApi'" -or
    $sourceBadging -notmatch "native-code: '$expectedAbi'") {
    throw "$contract production APK package/API/ABI identity mismatch"
}
$sourceManifest = Invoke-Checked `
    "production APK manifest audit" $aapt2 `
    @("dump", "xmltree", $sourceApk, "--file", "AndroidManifest.xml")
if ($sourceManifest -match [regex]::Escape($acceptanceActivity) -or
    $sourceManifest -match "E: instrumentation") {
    throw "$contract production APK contains emulator-only test hooks"
}

$unsignedVerification = @(& $apksigner verify --verbose $sourceApk 2>&1)
$unsignedVerificationCode = $LASTEXITCODE
if ($unsignedVerificationCode -eq 0) {
    throw "$contract source APK is not proven unsigned"
}
$sourceListing = Invoke-Checked `
    "production APK signature-entry audit" `
    $cmake `
    @("-E", "tar", "tf", $sourceApk)
if ($sourceListing -match
    "(?im)^META-INF/[^/]+[.](SF|RSA|DSA|EC)$") {
    throw "$contract source APK unexpectedly contains signature entries"
}
Assert-ArchiveLibraries $sourceApk $cmake "production APK"

$runStamp = Get-Date -Format "yyyyMMdd-HHmmss"
if ($OutputRoot.Length -eq 0) {
    $OutputRoot = Join-Path $repositoryRoot `
        "out/.codex-tmp/android-emulator-acceptance-$runStamp"
}
if (Test-Path -LiteralPath $OutputRoot) {
    throw "$contract output root already exists: $OutputRoot"
}
$runRoot = [IO.Path]::GetFullPath($OutputRoot)
[IO.Directory]::CreateDirectory($runRoot) | Out-Null
$stage = Join-Path $runRoot "android-project"
[IO.Directory]::CreateDirectory($stage) | Out-Null

foreach ($directory in @("assets", "gradle", "libs", "res", "src")) {
    Copy-Item -LiteralPath (Join-Path $generatedProject $directory) `
        -Destination (Join-Path $stage $directory) -Recurse
}
foreach ($file in @(
        "AndroidManifest.xml",
        "build.gradle",
        "gradle.properties",
        "gradlew",
        "gradlew.bat",
        "local.properties")) {
    Copy-Item -LiteralPath (Join-Path $generatedProject $file) `
        -Destination (Join-Path $stage $file)
}

$stagedActivity = Join-Path $stage `
    "src/app/devour/client/DevourEmulatorAcceptanceActivity.java"
Copy-Item -LiteralPath $acceptanceSource -Destination $stagedActivity
$stagedWireGuardFixture = Join-Path $stage `
    "src/app/devour/client/DevourEmulatorWireGuardFixture.java"
Copy-Item `
    -LiteralPath $wireGuardFixtureSource `
    -Destination $stagedWireGuardFixture
$stagedAmneziaWireGuardFixture = Join-Path $stage `
    "src/app/devour/client/DevourEmulatorAmneziaWireGuardFixture.java"
Copy-Item `
    -LiteralPath $amneziaWireGuardFixtureSource `
    -Destination $stagedAmneziaWireGuardFixture
$stagedUserspaceFixture = Join-Path $stage `
    "src/app/devour/client/DevourEmulatorUserspaceFixture.java"
Copy-Item `
    -LiteralPath $userspaceFixtureSource `
    -Destination $stagedUserspaceFixture
$stagedOpenVpnFixture = Join-Path $stage `
    "src/app/devour/client/DevourEmulatorOpenVpnFixture.java"
Copy-Item `
    -LiteralPath $openVpnFixtureSource `
    -Destination $stagedOpenVpnFixture
$stagedManifestPath = Join-Path $stage "AndroidManifest.xml"
$stagedManifest = [IO.File]::ReadAllText($stagedManifestPath)
if ($stagedManifest -match [regex]::Escape($acceptanceActivity) -or
    $stagedManifest -match "<instrumentation") {
    throw "$contract generated project already contains emulator-only hooks"
}
$stagedManifest = $stagedManifest.Replace(
    "<application",
    '<application android:debuggable="true"')
$activityXml = @"
        <activity
            android:name="$acceptanceActivity"
            android:excludeFromRecents="true"
            android:exported="true"
            android:label="Devour Emulator Acceptance"
            android:theme="@android:style/Theme.Material.Light.NoActionBar" />
"@
if (-not $stagedManifest.Contains("</application>")) {
    throw "$contract generated manifest has no application closing element"
}
$stagedManifest = $stagedManifest.Replace(
    "</application>", $activityXml + "    </application>")
[IO.File]::WriteAllText(
    $stagedManifestPath,
    $stagedManifest,
    [Text.UTF8Encoding]::new($false))

$previousJavaHome = $env:JAVA_HOME
$previousAndroidSdkRoot = $env:ANDROID_SDK_ROOT
$previousAndroidHome = $env:ANDROID_HOME
$previousGradleOpts = $env:GRADLE_OPTS
$previousAvdHome = $env:ANDROID_AVD_HOME
$ownedEmulator = $false
$ownedEmulatorProcess = $null
$ownedAvdHome = ""
$deviceSerial = $Serial
$installedByVerifier = $false
$succeeded = $false
$keystore = Join-Path $runRoot "NON_SECRET_EMULATOR_TEST_ONLY.jks"
$openVpnPkiClasses = Join-Path $runRoot "openvpn-pki-generator-classes"
$openVpnTestCa = Join-Path $runRoot "NON_SECRET_OPENVPN_TEST_CA"
$openVpnTestCertificate = Join-Path $runRoot `
    "NON_SECRET_OPENVPN_TEST_CERTIFICATE"
$openVpnTestPrivateKey = Join-Path $runRoot `
    "NON_SECRET_OPENVPN_TEST_PRIVATE_KEY"
$openVpnServerStdout = Join-Path $runRoot "openvpn-test-server.stdout.log"
$openVpnServerStderr = Join-Path $runRoot "openvpn-test-server.stderr.log"
$openVpnServerStatus = Join-Path $runRoot "openvpn-test-server.status.txt"
$emulatorStdout = Join-Path $runRoot "emulator.stdout.log"
$emulatorStderr = Join-Path $runRoot "emulator.stderr.log"
$deviceLog = Join-Path $runRoot "device.logcat.txt"
$consentDump = Join-Path $runRoot "vpn-consent-ui.xml"
$udpListener = $null
$tcpListener = $null
$acceptedTcpClient = $null
$openVpnServerProcess = $null
$wireGuardHandshakeBytes = 0
$wireGuardHandshakeSender = ""
$amneziaWireGuardHandshakeBytes = 0
$amneziaWireGuardHandshakeSender = ""
$amneziaWireGuardHeaderHex = ""
$openVpnDatagramBytes = 0
$openVpnUnderlaySender = ""
$openVpnFirstByteHex = ""
$openVpnConnectedVirtualAddress = ""
$openVpnConnectedServerBytesReceived = 0L

try {
    $env:JAVA_HOME = $jdk
    $env:ANDROID_SDK_ROOT = $sdk
    $env:ANDROID_HOME = $sdk
    $env:GRADLE_OPTS =
        "-Dorg.gradle.daemon=false -Dorg.gradle.jvmargs=-Xmx4096m"

    Push-Location -LiteralPath $stage
    try {
        Invoke-Checked `
            "test-only Android Gradle build" `
            (Join-Path $stage "gradlew.bat") `
            @("--no-daemon", "--stacktrace", "assembleRelease") | Out-Null
    }
    finally {
        Pop-Location
    }

    $stagedUnsignedApks = @(
        Get-ChildItem -LiteralPath `
            (Join-Path $stage "build/outputs/apk/release") `
            -Filter "*-release-unsigned.apk" -File
    )
    if ($stagedUnsignedApks.Count -ne 1) {
        throw "$contract test-only build must produce exactly one unsigned APK"
    }
    $stagedUnsignedApk = $stagedUnsignedApks[0].FullName
    $testManifest = Invoke-Checked `
        "test-only APK manifest audit" $aapt2 `
        @("dump", "xmltree", $stagedUnsignedApk,
            "--file", "AndroidManifest.xml")
    if ($testManifest -notmatch [regex]::Escape($acceptanceActivity) -or
        $testManifest -notmatch 'android:debuggable[(]0x0101000f[)]=true' -or
        $testManifest -match "E: instrumentation") {
        throw "$contract test APK hook manifest is not exact"
    }
    Assert-ArchiveLibraries $stagedUnsignedApk $cmake "test-only APK"

    $testPassword = "devour-emulator-only"
    Invoke-Checked `
        "ephemeral test certificate generation" `
        $keytool `
        @(
            "-genkeypair", "-noprompt",
            "-keystore", $keystore,
            "-storepass", $testPassword,
            "-keypass", $testPassword,
            "-alias", "devour-emulator-test",
            "-dname",
            "CN=Devour Emulator Test,OU=NonProduction,O=Devour,L=Novosibirsk,C=RU",
            "-validity", "1",
            "-keyalg", "RSA",
            "-keysize", "3072",
            "-sigalg", "SHA256withRSA"
        ) | Out-Null

    $signedApk = Join-Path $runRoot `
        "Devour-$expectedAbi-emulator-test-signed.apk"
    Invoke-Checked `
        "test-only APK signing" `
        $apksigner `
        @(
            "sign",
            "--ks", $keystore,
            "--ks-key-alias", "devour-emulator-test",
            "--ks-pass", "pass:$testPassword",
            "--key-pass", "pass:$testPassword",
            "--out", $signedApk,
            $stagedUnsignedApk
        ) | Out-Null
    [IO.File]::Delete($keystore)
    $signingProof = Invoke-Checked `
        "test-only APK signature verification" `
        $apksigner `
        @("verify", "--verbose", "--print-certs", $signedApk)
    if ($signingProof -notmatch "Verified using v3 scheme.*true" -or
        $signingProof -notmatch "OU=NonProduction") {
        throw "$contract test-only APK signature identity mismatch"
    }
    $signedHash = Get-Sha256 $signedApk
    $signedBytes = (Get-Item -LiteralPath $signedApk).Length

    [IO.Directory]::CreateDirectory($openVpnPkiClasses) | Out-Null
    Invoke-Checked `
        "compile one-use OpenVPN test PKI generator" `
        $javac `
        @("-d", $openVpnPkiClasses, $openVpnFixtureSource) | Out-Null
    Invoke-Checked `
        "generate one-use non-secret OpenVPN test PKI" `
        $java `
        @(
            "-cp", $openVpnPkiClasses,
            "app.devour.client.DevourEmulatorOpenVpnFixture",
            $openVpnTestCa,
            $openVpnTestCertificate,
            $openVpnTestPrivateKey
        ) | Out-Null
    foreach ($credentialPath in @(
            $openVpnTestCa,
            $openVpnTestCertificate,
            $openVpnTestPrivateKey)) {
        if (-not (Test-Path -LiteralPath $credentialPath -PathType Leaf) -or
            (Get-Item -LiteralPath $credentialPath).Length -lt 64) {
            throw "$contract one-use OpenVPN test PKI generation failed"
        }
    }

    if ($deviceSerial.Length -eq 0) {
        if (($EmulatorPort % 2) -ne 0) {
            throw "$contract emulator console port must be even"
        }
        $deviceSerial = "emulator-$EmulatorPort"
        $currentDevices = Invoke-Checked `
            "ADB device inventory" $adb @("devices", "-l")
        if ($currentDevices -match `
            "(?m)^$([regex]::Escape($deviceSerial))\s+") {
            throw "$contract requested emulator port is already in use"
        }
        $acceleration = Invoke-Checked `
            "Android emulator acceleration check" `
            $emulatorCheck @("accel")
        if ($acceleration -notmatch "(?m)^0$" -or
            $acceleration -notmatch "installed and usable") {
            throw "$contract Android emulator acceleration is unavailable"
        }

        $ownedAvdHome = Join-Path $runRoot "avd"
        [IO.Directory]::CreateDirectory($ownedAvdHome) | Out-Null
        $env:ANDROID_AVD_HOME = $ownedAvdHome
        $avdName = "DevourApi36X64"
        $avdOutput = @(
            "no" | & $avdManager create avd `
                -n $avdName `
                -k "system-images;android-$expectedApi;default;$expectedAbi" `
                -d "pixel_6" `
                --force 2>&1
        )
        $avdExit = $LASTEXITCODE
        foreach ($line in $avdOutput) {
            Write-Host $line
        }
        if ($avdExit -ne 0) {
            throw "$contract AVD creation failed with exit code $avdExit"
        }
        $emulatorArguments = @(
            "-avd", $avdName,
            "-port", $EmulatorPort.ToString(),
            "-no-window",
            "-no-audio",
            "-no-boot-anim",
            "-no-snapshot",
            "-wipe-data",
            "-gpu", "software",
            "-accel", "on",
            "-memory", "3072",
            "-cores", "4",
            "-camera-back", "none",
            "-camera-front", "none",
            "-no-metrics"
        )
        $ownedEmulatorProcess = Start-Process `
            -FilePath $emulator `
            -ArgumentList $emulatorArguments `
            -PassThru `
            -WindowStyle Hidden `
            -RedirectStandardOutput $emulatorStdout `
            -RedirectStandardError $emulatorStderr
        $ownedEmulator = $true
        Wait-ForDeviceBoot 240
    }
    else {
        Wait-ForDeviceBoot 30
    }

    $api = (Get-AdbOutput `
            "device API query" `
            @("shell", "getprop", "ro.build.version.sdk")).Trim()
    $abi = (Get-AdbOutput `
            "device ABI query" `
            @("shell", "getprop", "ro.product.cpu.abi")).Trim()
    $isEmulator = (Get-AdbOutput `
            "device emulator identity query" `
            @("shell", "getprop", "ro.kernel.qemu")).Trim()
    if ($api -ne $expectedApi -or $abi -ne $expectedAbi -or
        $isEmulator -ne "1") {
        throw "$contract requires an API $expectedApi $expectedAbi emulator"
    }

    $existingPackageLines = @(
        & $adb -s $deviceSerial shell pm path $targetPackage 2>&1
    )
    $existingPackageCode = $LASTEXITCODE
    if ($existingPackageCode -eq 0) {
        if (-not $ReplaceInstalledPackage -and -not $ownedEmulator) {
            throw "$contract target package is already installed; pass -ReplaceInstalledPackage only for a disposable test emulator"
        }
        $uninstall = Get-AdbOutput `
            "remove previous disposable test package" `
            @("uninstall", $targetPackage)
        if ($uninstall.Trim() -ne "Success") {
            throw "$contract unable to replace previous disposable test package"
        }
    }

    $install = Get-AdbOutput `
        "install test-only APK" `
        @("install", "--no-streaming", $signedApk)
    if ($install -notmatch "(?m)^Success$") {
        throw "$contract APK installation did not report Success"
    }
    $installedByVerifier = $true

    $packageInventory = Get-AdbOutput `
        "installed package UID query" `
        @("shell", "pm", "list", "packages", "-U")
    $uidMatch = [regex]::Match(
        $packageInventory,
        "(?m)^package:$([regex]::Escape($targetPackage)) uid:(\d+)\s*$")
    if (-not $uidMatch.Success) {
        throw "$contract installed package UID is unavailable"
    }
    $packageUid = $uidMatch.Groups[1].Value

    Get-AdbOutput `
        "reset VPN consent" `
        @("shell", "cmd", "appops", "set", $targetPackage,
            "ACTIVATE_VPN", "ignore") | Out-Null
    Get-AdbOutput `
        "grant emulator notification permission" `
        @("shell", "pm", "grant", $targetPackage,
            "android.permission.POST_NOTIFICATIONS") | Out-Null
    Get-AdbOutput `
        "clear device log" @("shell", "logcat", "-c") | Out-Null

    $launch = Get-AdbOutput `
        "launch production Qt activity" `
        @("shell", "am", "start", "-W", "-n",
            "$targetPackage/.DevourActivity")
    if ($launch -notmatch "(?m)^Status: ok$" -or
        $launch -notmatch `
            "(?m)^Activity: $([regex]::Escape($targetPackage))/[.]DevourActivity$") {
        throw "$contract Qt launcher activity did not start"
    }
    Start-Sleep -Seconds 5
    $appProcessId = (Get-AdbOutput `
            "Qt process query" `
            @("shell", "pidof", $targetPackage)).Trim()
    if ($appProcessId -notmatch "^\d+$") {
        throw "$contract Qt process is not alive after startup smoke"
    }
    $activities = Get-AdbOutput `
        "Qt resumed activity query" `
        @("shell", "dumpsys", "activity", "activities")
    if ($activities -notmatch `
        "topResumedActivity=.*$([regex]::Escape($targetPackage))/[.]DevourActivity") {
        throw "$contract Qt activity is not top-resumed"
    }
    $qmlLog = Get-AdbOutput `
        "Qt startup log audit" `
        @("shell", "logcat", "-d", "-v", "brief")
    if ($qmlLog -match `
        "FATAL EXCEPTION|AndroidRuntime: FATAL|UnsatisfiedLinkError|QQmlApplicationEngine failed|module .* is not installed") {
        throw "$contract Qt startup emitted a fatal runtime diagnostic"
    }

    Get-AdbOutput `
        "stop Qt activity before acceptance" `
        @("shell", "am", "force-stop", $targetPackage) | Out-Null
    Get-AdbOutput `
        "clear acceptance log" @("shell", "logcat", "-c") | Out-Null
    $acceptanceLaunch = Get-AdbOutput `
        "launch acceptance activity" `
        @(
            "shell", "am", "start", "-W",
            "-a", "app.devour.client.acceptance.RUN",
            "-n", "$targetPackage/.$($acceptanceActivity.Split('.')[-1])"
        )
    if ($acceptanceLaunch -notmatch "(?m)^Status: ok$" -or
        $acceptanceLaunch -notmatch `
            "(?m)^Activity: com[.]android[.]vpndialogs/[.]ConfirmDialog$") {
        throw "$contract real system VPN-consent activity did not become active"
    }
    $pendingLog = Wait-ForLogPattern `
        "RBAT0001 CONSENT_PENDING uid=$packageUid" 10000
    if ($pendingLog -match "RBAT0001 FAIL") {
        throw "$contract acceptance activity failed before consent"
    }

    $deviceConsentXml = "/sdcard/devour-rbat0001-consent.xml"
    Get-AdbOutput `
        "dump system VPN-consent UI" `
        @("shell", "uiautomator", "dump", $deviceConsentXml) | Out-Null
    $consentXml = Get-AdbOutput `
        "read system VPN-consent UI" `
        @("exec-out", "cat", $deviceConsentXml)
    [IO.File]::WriteAllText(
        $consentDump,
        $consentXml,
        [Text.UTF8Encoding]::new($false))
    try {
        [xml]$consentDocument = $consentXml
    }
    catch {
        throw "$contract system VPN-consent UI dump is not valid XML"
    }
    $vpnDialogNodes = @($consentDocument.SelectNodes(
            "//node[@package='com.android.vpndialogs']"))
    $titleNode = $consentDocument.SelectSingleNode(
        "//node[@resource-id='android:id/alertTitle' and @text='Connection request']")
    if ($vpnDialogNodes.Count -eq 0 -or $null -eq $titleNode) {
        throw "$contract visible window is not the system VPN-consent dialog"
    }
    $positiveButtonNode = $consentDocument.SelectSingleNode(
        "//node[@resource-id='android:id/button1' and @text='OK']")
    if ($null -eq $positiveButtonNode) {
        throw "$contract system VPN-consent positive button is unavailable"
    }
    $positiveButton = [regex]::Match(
        $positiveButtonNode.bounds,
        '^\[(\d+),(\d+)\]\[(\d+),(\d+)\]$')
    if (-not $positiveButton.Success) {
        throw "$contract system VPN-consent positive button bounds are invalid"
    }
    $tapX = [int]((
            [int]$positiveButton.Groups[1].Value +
            [int]$positiveButton.Groups[3].Value) / 2)
    $tapY = [int]((
            [int]$positiveButton.Groups[2].Value +
            [int]$positiveButton.Groups[4].Value) / 2)
    Get-AdbOutput `
        "accept system VPN consent" `
        @("shell", "input", "tap", $tapX.ToString(), $tapY.ToString()) |
        Out-Null

    $runtimeLog = Wait-ForLogPattern `
        "RBAT0001 (PASS|FAIL)" 15000
    if ($runtimeLog -notmatch `
            "RBAT0001 SERVICE starting=true foreground=true failure=true running=false" -or
        $runtimeLog -notmatch `
            "RBAT0001 PASS phase=runtime tests=4 uid=$packageUid" -or
        $runtimeLog -match "RBAT0001 FAIL") {
        throw "$contract runtime acceptance did not reach the exact terminal PASS"
    }
    $appOpsAllowed = Get-AdbOutput `
        "accepted VPN app-op query" `
        @("shell", "cmd", "appops", "get", $targetPackage,
            "ACTIVATE_VPN")
    if ($appOpsAllowed -notmatch "ACTIVATE_VPN: allow") {
        throw "$contract system did not persist accepted VPN consent"
    }
    $services = Get-AdbOutput `
        "post-failure service cleanup audit" `
        @("shell", "dumpsys", "activity", "services", $targetPackage)
    if ($services -notmatch "(?m)^  [(]nothing[)]$") {
        throw "$contract fail-closed service remained registered"
    }

    # RBAT0001 proves every packaged JNI artifact can be loaded. Start the
    # data-plane acceptance in a fresh process so the selected WireGuard Go
    # runtime is the only Go c-shared runtime initialized in that process.
    Get-AdbOutput `
        "restart after all-library load smoke" `
        @("shell", "am", "force-stop", $targetPackage) | Out-Null

    $udpListener = [Net.Sockets.UdpClient]::new(
        [Net.Sockets.AddressFamily]::InterNetwork)
    $udpListener.Client.ExclusiveAddressUse = $true
    $udpListener.Client.Bind(
        [Net.IPEndPoint]::new(
            [Net.IPAddress]::Any,
            $wireGuardHostPort))
    $wireGuardReceiveTask = $udpListener.ReceiveAsync()
    Get-AdbOutput `
        "clear WireGuard TUN acceptance log" `
        @("shell", "logcat", "-c") | Out-Null
    $wireGuardLaunch = Get-AdbOutput `
        "launch WireGuard TUN acceptance" `
        @(
            "shell", "am", "start", "-W",
            "-a", "app.devour.client.acceptance.VERIFY_WIREGUARD_TUN",
            "-n", "$targetPackage/.$($acceptanceActivity.Split('.')[-1])"
        )
    if ($wireGuardLaunch -notmatch "(?m)^Status: ok$") {
        throw "$contract WireGuard TUN acceptance activity did not start"
    }
    $wireGuardLog = Wait-ForLogPattern `
        "RBAT0002 (PASS|FAIL)" 30000
    if ($wireGuardLog -notmatch `
            "RBAT0002 ACTIVE_WG starting=true foreground=true tun=true engine=true service=true vpn=true cleanup=true" -or
        $wireGuardLog -notmatch `
            "RBAT0002 PASS phase=wireguard-tun tests=4 uid=$packageUid" -or
        $wireGuardLog -match "RBAT0002 FAIL") {
        throw "$contract WireGuard TUN acceptance did not reach the exact terminal PASS"
    }
    if (-not $wireGuardReceiveTask.Wait(5000)) {
        throw "$contract host did not receive the WireGuard handshake initiation"
    }
    $wireGuardDatagram = $wireGuardReceiveTask.Result
    $wireGuardHandshakeBytes = $wireGuardDatagram.Buffer.Length
    $wireGuardHandshakeSender =
        $wireGuardDatagram.RemoteEndPoint.Address.ToString() + ":" +
        $wireGuardDatagram.RemoteEndPoint.Port.ToString()
    if ($wireGuardHandshakeBytes -ne $wireGuardHandshakeBytesExpected) {
        throw "$contract host received an unexpected WireGuard datagram size: $wireGuardHandshakeBytes"
    }
    $udpListener.Close()
    $udpListener = $null

    $postWireGuardServices = Get-AdbOutput `
        "post-WireGuard service cleanup audit" `
        @("shell", "dumpsys", "activity", "services", $targetPackage)
    if ($postWireGuardServices -notmatch "(?m)^  [(]nothing[)]$") {
        throw "$contract WireGuard service remained registered after stop"
    }

    # The AWG fork is a separate Go c-shared runtime. Force-stop the WireGuard
    # process before proving AWG so both runtimes never coexist in one process.
    Get-AdbOutput `
        "restart before AmneziaWG TUN acceptance" `
        @("shell", "am", "force-stop", $targetPackage) | Out-Null

    $udpListener = [Net.Sockets.UdpClient]::new(
        [Net.Sockets.AddressFamily]::InterNetwork)
    $udpListener.Client.ExclusiveAddressUse = $true
    $udpListener.Client.Bind(
        [Net.IPEndPoint]::new(
            [Net.IPAddress]::Any,
            $amneziaWireGuardHostPort))
    $amneziaWireGuardReceiveTask = $udpListener.ReceiveAsync()
    Get-AdbOutput `
        "clear AmneziaWG TUN acceptance log" `
        @("shell", "logcat", "-c") | Out-Null
    $amneziaWireGuardLaunch = Get-AdbOutput `
        "launch AmneziaWG TUN acceptance" `
        @(
            "shell", "am", "start", "-W",
            "-a", "app.devour.client.acceptance.VERIFY_AMNEZIA_WIREGUARD_TUN",
            "-n", "$targetPackage/.$($acceptanceActivity.Split('.')[-1])"
        )
    if ($amneziaWireGuardLaunch -notmatch "(?m)^Status: ok$") {
        throw "$contract AmneziaWG TUN acceptance activity did not start"
    }
    $amneziaWireGuardLog = Wait-ForLogPattern `
        "RBAT0003 (PASS|FAIL)" 30000
    if ($amneziaWireGuardLog -notmatch `
            "RBAT0003 ACTIVE_AWG starting=true foreground=true tun=true engine=true service=true vpn=true cleanup=true" -or
        $amneziaWireGuardLog -notmatch `
            "RBAT0003 PASS phase=amnezia-wireguard-tun tests=4 uid=$packageUid" -or
        $amneziaWireGuardLog -match "RBAT0003 FAIL") {
        throw "$contract AmneziaWG TUN acceptance did not reach the exact terminal PASS"
    }
    if (-not $amneziaWireGuardReceiveTask.Wait(5000)) {
        throw "$contract host did not receive the AmneziaWG handshake initiation"
    }
    $amneziaWireGuardDatagram = $amneziaWireGuardReceiveTask.Result
    $amneziaWireGuardHandshakeBytes =
        $amneziaWireGuardDatagram.Buffer.Length
    $amneziaWireGuardHandshakeSender =
        $amneziaWireGuardDatagram.RemoteEndPoint.Address.ToString() + ":" +
        $amneziaWireGuardDatagram.RemoteEndPoint.Port.ToString()
    if ($amneziaWireGuardHandshakeBytes -ne
        $amneziaWireGuardHandshakeBytesExpected) {
        throw "$contract host received an unexpected AmneziaWG datagram size: $amneziaWireGuardHandshakeBytes"
    }
    $headerOffset = $amneziaWireGuardInitiationPadding
    for ($index = 0; $index -lt
        $amneziaWireGuardInitiationHeader.Length; ++$index) {
        if ($amneziaWireGuardDatagram.Buffer[$headerOffset + $index] -ne
            $amneziaWireGuardInitiationHeader[$index]) {
            throw "$contract host did not observe the configured AmneziaWG initiation header"
        }
    }
    [byte[]]$observedAmneziaWireGuardHeader = @(
        $amneziaWireGuardDatagram.Buffer[
            $headerOffset..($headerOffset + 3)])
    $amneziaWireGuardHeaderHex = (($observedAmneziaWireGuardHeader |
            ForEach-Object { "{0:x2}" -f [int]$_ }) -join "")
    $udpListener.Close()
    $udpListener = $null

    $postAmneziaWireGuardServices = Get-AdbOutput `
        "post-AmneziaWG service cleanup audit" `
        @("shell", "dumpsys", "activity", "services", $targetPackage)
    if ($postAmneziaWireGuardServices -notmatch "(?m)^  [(]nothing[)]$") {
        throw "$contract AmneziaWG service remained registered after stop"
    }

    # Xray/Reality and Hysteria2 share the pinned sing-box Go runtime. Start
    # that runtime in a fresh process after the distinct AWG Go runtime has
    # exited, then drive ordinary app traffic through the real Android TUN.
    Get-AdbOutput `
        "restart before Xray/Reality TUN acceptance" `
        @("shell", "am", "force-stop", $targetPackage) | Out-Null

    $tcpListener = [Net.Sockets.TcpListener]::new(
        [Net.IPAddress]::Any,
        $xrayHostPort)
    $tcpListener.Server.ExclusiveAddressUse = $true
    $tcpListener.Start()
    $xrayAcceptTask = $tcpListener.AcceptTcpClientAsync()
    Get-AdbOutput `
        "clear Xray/Reality TUN acceptance log" `
        @("shell", "logcat", "-c") | Out-Null
    $xrayLaunch = Get-AdbOutput `
        "launch Xray/Reality TUN acceptance" `
        @(
            "shell", "am", "start", "-W",
            "-a", "app.devour.client.acceptance.VERIFY_XRAY_TUN",
            "-n", "$targetPackage/.$($acceptanceActivity.Split('.')[-1])"
        )
    if ($xrayLaunch -notmatch "(?m)^Status: ok$") {
        throw "$contract Xray/Reality TUN acceptance activity did not start"
    }
    $xrayReadyLog = Wait-ForLogPattern `
        "RBAT0004 TUN_READY externalTrafficRequired=true" 15000
    Get-AdbOutput `
        "inject external-UID TCP traffic through Xray/Reality TUN" `
        @(
            "shell",
            "printf RBAT0004 | toybox timeout -s KILL 3 toybox nc -w 2 198.51.100.7 443; exit 0"
        ) | Out-Null
    if (-not $xrayAcceptTask.Wait(5000)) {
        throw "$contract host did not accept the Xray/Reality underlay TCP connection"
    }
    $acceptedTcpClient = $xrayAcceptTask.Result
    $xrayUnderlaySender =
        $acceptedTcpClient.Client.RemoteEndPoint.Address.ToString() + ":" +
        $acceptedTcpClient.Client.RemoteEndPoint.Port.ToString()
    [byte[]]$xrayClientHelloBuffer = New-Object byte[] 4096
    $xrayReadTask = $acceptedTcpClient.GetStream().ReadAsync(
        $xrayClientHelloBuffer,
        0,
        $xrayClientHelloBuffer.Length)
    if (-not $xrayReadTask.Wait(5000)) {
        throw "$contract host accepted Xray/Reality TCP without receiving a TLS record"
    }
    $xrayClientHelloBytes = $xrayReadTask.Result
    if ($xrayClientHelloBytes -lt $minimumXrayClientHelloBytes -or
        $xrayClientHelloBuffer[0] -ne 0x16 -or
        $xrayClientHelloBuffer[1] -ne 0x03) {
        throw "$contract host did not observe an Xray/Reality TLS ClientHello record"
    }
    $acceptedTcpClient.Close()
    $acceptedTcpClient = $null
    $tcpListener.Stop()
    $tcpListener = $null

    $xrayLog = Wait-ForLogPattern `
        "RBAT0004 (PASS|FAIL)" 30000
    if ($xrayLog -notmatch `
            "RBAT0004 ACTIVE_XRAY starting=true foreground=true tun=true engine=true service=true vpn=true tunneledTraffic=true cleanup=true" -or
        $xrayLog -notmatch `
            "RBAT0004 PASS phase=xray-reality-tun tests=4 uid=$packageUid" -or
        $xrayLog -match "RBAT0004 FAIL") {
        throw "$contract Xray/Reality TUN acceptance did not reach the exact terminal PASS"
    }

    $postXrayServices = Get-AdbOutput `
        "post-Xray/Reality service cleanup audit" `
        @("shell", "dumpsys", "activity", "services", $targetPackage)
    if ($postXrayServices -notmatch "(?m)^  [(]nothing[)]$") {
        throw "$contract Xray/Reality service remained registered after stop"
    }

    Get-AdbOutput `
        "restart before Hysteria2 TUN acceptance" `
        @("shell", "am", "force-stop", $targetPackage) | Out-Null
    $udpListener = [Net.Sockets.UdpClient]::new(
        [Net.Sockets.AddressFamily]::InterNetwork)
    $udpListener.Client.ExclusiveAddressUse = $true
    $udpListener.Client.Bind(
        [Net.IPEndPoint]::new(
            [Net.IPAddress]::Any,
            $hysteria2HostPort))
    $hysteria2ReceiveTask = $udpListener.ReceiveAsync()
    Get-AdbOutput `
        "clear Hysteria2 TUN acceptance log" `
        @("shell", "logcat", "-c") | Out-Null
    $hysteria2Launch = Get-AdbOutput `
        "launch Hysteria2 TUN acceptance" `
        @(
            "shell", "am", "start", "-W",
            "-a", "app.devour.client.acceptance.VERIFY_HYSTERIA2_TUN",
            "-n", "$targetPackage/.$($acceptanceActivity.Split('.')[-1])"
        )
    if ($hysteria2Launch -notmatch "(?m)^Status: ok$") {
        throw "$contract Hysteria2 TUN acceptance activity did not start"
    }
    $hysteria2ReadyLog = Wait-ForLogPattern `
        "RBAT0005 TUN_READY externalTrafficRequired=true" 15000
    Get-AdbOutput `
        "inject external-UID UDP traffic through Hysteria2 TUN" `
        @(
            "shell",
            "printf RBAT0005 | toybox timeout -s KILL 3 toybox nc -u -w 2 198.51.100.7 443; exit 0"
        ) | Out-Null
    if (-not $hysteria2ReceiveTask.Wait(5000)) {
        throw "$contract host did not receive a Hysteria2 QUIC Initial"
    }
    $hysteria2Datagram = $hysteria2ReceiveTask.Result
    $hysteria2InitialBytes = $hysteria2Datagram.Buffer.Length
    $hysteria2UnderlaySender =
        $hysteria2Datagram.RemoteEndPoint.Address.ToString() + ":" +
        $hysteria2Datagram.RemoteEndPoint.Port.ToString()
    if ($hysteria2InitialBytes -lt $minimumHysteria2InitialBytes -or
        (($hysteria2Datagram.Buffer[0] -band 0xc0) -ne 0xc0)) {
        throw "$contract host did not observe a canonical Hysteria2 QUIC Initial"
    }
    $hysteria2FirstByteHex = "{0:x2}" -f `
        [int]$hysteria2Datagram.Buffer[0]
    $udpListener.Close()
    $udpListener = $null

    $hysteria2Log = Wait-ForLogPattern `
        "RBAT0005 (PASS|FAIL)" 30000
    if ($hysteria2Log -notmatch `
            "RBAT0005 ACTIVE_HY2 starting=true foreground=true tun=true engine=true service=true vpn=true tunneledTraffic=true cleanup=true" -or
        $hysteria2Log -notmatch `
            "RBAT0005 PASS phase=hysteria2-tun tests=4 uid=$packageUid" -or
        $hysteria2Log -match "RBAT0005 FAIL") {
        throw "$contract Hysteria2 TUN acceptance did not reach the exact terminal PASS"
    }

    $postHysteria2Services = Get-AdbOutput `
        "post-Hysteria2 service cleanup audit" `
        @("shell", "dumpsys", "activity", "services", $targetPackage)
    if ($postHysteria2Services -notmatch "(?m)^  [(]nothing[)]$") {
        throw "$contract Hysteria2 service remained registered after stop"
    }

    # OpenVPN3 owns its negotiation-time TUN builder, so a non-responsive
    # emulator-only endpoint must remain STARTING. This proves the real native
    # client parsed an in-memory one-use test PKI, protected/bound its exact
    # underlay socket, emitted an OpenVPN datagram, and then cancelled cleanly
    # without claiming CONNECTED or an established VPN transport.
    Get-AdbOutput `
        "restart before OpenVPN native-start acceptance" `
        @("shell", "am", "force-stop", $targetPackage) | Out-Null
    $udpListener = [Net.Sockets.UdpClient]::new(
        [Net.Sockets.AddressFamily]::InterNetwork)
    $udpListener.Client.ExclusiveAddressUse = $true
    $udpListener.Client.Bind(
        [Net.IPEndPoint]::new(
            [Net.IPAddress]::Any,
            $openVpnHostPort))
    $openVpnReceiveTask = $udpListener.ReceiveAsync()
    Get-AdbOutput `
        "clear OpenVPN native-start acceptance log" `
        @("shell", "logcat", "-c") | Out-Null
    $openVpnLaunch = Get-AdbOutput `
        "launch OpenVPN native-start acceptance" `
        @(
            "shell", "am", "start", "-W",
            "-a",
            "app.devour.client.acceptance.VERIFY_OPENVPN_NATIVE_START",
            "-n", "$targetPackage/.$($acceptanceActivity.Split('.')[-1])"
        )
    if ($openVpnLaunch -notmatch "(?m)^Status: ok$") {
        throw "$contract OpenVPN native-start acceptance activity did not start"
    }
    $openVpnReadyLog = Wait-ForLogPattern `
        "RBAT0006 NATIVE_START starting=true foreground=true protect=true outboundTrafficRequired=true externalServerRequired=true connected=false tun=false vpn=false" `
        25000
    if (-not $openVpnReceiveTask.Wait(5000)) {
        throw "$contract host did not receive an OpenVPN native underlay datagram"
    }
    $openVpnDatagram = $openVpnReceiveTask.Result
    $openVpnDatagramBytes = $openVpnDatagram.Buffer.Length
    $openVpnUnderlaySender =
        $openVpnDatagram.RemoteEndPoint.Address.ToString() + ":" +
        $openVpnDatagram.RemoteEndPoint.Port.ToString()
    $openVpnOpcode = $openVpnDatagram.Buffer[0] -band 0xf8
    if ($openVpnDatagramBytes -lt $minimumOpenVpnDatagramBytes -or
        $openVpnOpcode -notin @(0x38, 0x50)) {
        throw "$contract host did not observe an OpenVPN native hard-reset datagram"
    }
    $openVpnFirstByteHex = "{0:x2}" -f `
        [int]$openVpnDatagram.Buffer[0]
    $udpListener.Close()
    $udpListener = $null

    $openVpnLog = Wait-ForLogPattern `
        "RBAT0006 (PASS|FAIL)" 20000
    if ($openVpnLog -notmatch `
            "RBAT0006 OPENVPN_NATIVE starting=true foreground=true protect=true outbound=true connected=false tun=false vpn=false cleanup=true" -or
        $openVpnLog -notmatch `
            "RBAT0006 PASS phase=openvpn-native-start tests=4 uid=$packageUid" -or
        $openVpnLog -match "RBAT0006 FAIL") {
        throw "$contract OpenVPN native-start acceptance did not reach the exact terminal PASS"
    }

    $postOpenVpnServices = Get-AdbOutput `
        "post-OpenVPN service cleanup audit" `
        @("shell", "dumpsys", "activity", "services", $targetPackage)
    if ($postOpenVpnServices -notmatch "(?m)^  [(]nothing[)]$") {
        throw "$contract OpenVPN service remained registered after stop"
    }

    # A distinct pinned OpenVPN 2.7.5 dev-null server completes TLS/data-channel
    # negotiation without mutating the Windows host network. The same one-use,
    # explicitly non-secret PKI is delivered only as bounded test-Activity
    # extras and is deleted in the verifier's finally block.
    Get-AdbOutput `
        "restart before OpenVPN connected-TUN acceptance" `
        @("shell", "am", "force-stop", $targetPackage) | Out-Null
    $openVpnServerArguments = @(
        "--dev", "null",
        "--mode", "server",
        "--proto", "udp",
        "--local", "127.0.0.1",
        "--port", $openVpnConnectedHostPort.ToString(),
        "--tls-server",
        "--ca", $openVpnTestCa,
        "--cert", $openVpnTestCertificate,
        "--key", $openVpnTestPrivateKey,
        "--dh", "none",
        "--remote-cert-tls", "client",
        "--topology", "subnet",
        "--ifconfig", "10.8.0.1", "255.255.255.0",
        "--ifconfig-pool", "10.8.0.2", "10.8.0.10", "255.255.255.0",
        "--push", '"topology subnet"',
        "--push", '"route-gateway 10.8.0.1"',
        "--push", '"route 198.51.100.0 255.255.255.0"',
        "--keepalive", "10", "60",
        "--data-ciphers",
        "AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305",
        "--auth", "SHA256",
        "--tls-version-min", "1.2",
        "--status", $openVpnServerStatus, "1",
        "--status-version", "2",
        "--management", "127.0.0.1", "41827",
        "--log", $openVpnServerStdout,
        "--verb", "3"
    )
    $openVpnServerProcess = Start-Process `
        -FilePath $openVpnServer `
        -ArgumentList $openVpnServerArguments `
        -PassThru `
        -WindowStyle Hidden `
        -RedirectStandardError $openVpnServerStderr
    $serverReady = $false
    $serverDeadline = [DateTime]::UtcNow.AddSeconds(10)
    while ([DateTime]::UtcNow -lt $serverDeadline) {
        if ($openVpnServerProcess.HasExited) {
            throw "$contract pinned OpenVPN test server exited before readiness"
        }
        try {
            $managementStatus = Get-OpenVpnManagementStatus 41827 1000
            $serverReady = $true
            break
        }
        catch {
            # Management is expected to refuse connections during early init.
        }
        Start-Sleep -Milliseconds 50
    }
    if (-not $serverReady) {
        throw "$contract pinned OpenVPN test server did not become ready"
    }
    Start-Sleep -Milliseconds 500

    $openVpnCaBase64 = [Convert]::ToBase64String(
        [IO.File]::ReadAllBytes($openVpnTestCa))
    $openVpnCertificateBase64 = [Convert]::ToBase64String(
        [IO.File]::ReadAllBytes($openVpnTestCertificate))
    $openVpnPrivateKeyBase64 = [Convert]::ToBase64String(
        [IO.File]::ReadAllBytes($openVpnTestPrivateKey))
    Get-AdbOutput `
        "clear OpenVPN connected-TUN acceptance log" `
        @("shell", "logcat", "-c") | Out-Null
    $openVpnConnectedLaunch = Get-AdbOutput `
        "launch OpenVPN connected-TUN acceptance" `
        @(
            "shell", "am", "start", "-W",
            "-a",
            "app.devour.client.acceptance.VERIFY_OPENVPN_CONNECTED_TUN",
            "--es", "rbat_openvpn_ca", $openVpnCaBase64,
            "--es", "rbat_openvpn_certificate",
            $openVpnCertificateBase64,
            "--es", "rbat_openvpn_private_key", $openVpnPrivateKeyBase64,
            "-n", "$targetPackage/.$($acceptanceActivity.Split('.')[-1])"
        )
    $openVpnCaBase64 = ""
    $openVpnCertificateBase64 = ""
    $openVpnPrivateKeyBase64 = ""
    if ($openVpnConnectedLaunch -notmatch "(?m)^Status: ok$") {
        throw "$contract OpenVPN connected-TUN acceptance activity did not start"
    }
    $openVpnConnectedReadyLog = Wait-ForLogPattern `
        "RBAT0007 TUN_READY externalTrafficRequired=true connected=true" `
        40000

    $serverConnected = $false
    $connectedDeadline = [DateTime]::UtcNow.AddSeconds(5)
    while ([DateTime]::UtcNow -lt $connectedDeadline) {
        try {
            $openVpnStatusText = Get-OpenVpnManagementStatus 41827 1000
        }
        catch {
            $openVpnStatusText = ""
        }
        if ($openVpnStatusText -match
                "(?m)^CLIENT_LIST,vpn[.]example[.]net," -and
            $openVpnStatusText -match ",10[.]8[.]0[.]2,") {
            $serverConnected = $true
            break
        }
        Start-Sleep -Milliseconds 50
    }
    if (-not $serverConnected) {
        throw "$contract pinned OpenVPN server did not confirm peer connection"
    }
    $openVpnTrafficLog = Wait-ForLogPattern `
        "RBAT0007 TRAFFIC_SUBMITTED tunneledTraffic=true" 10000
    Start-Sleep -Seconds 2
    $openVpnStatusText = Get-OpenVpnManagementStatus 41827 2000
    if ($openVpnStatusText -notmatch "(?m)^CLIENT_LIST,vpn[.]example[.]net," -or
        $openVpnStatusText -notmatch ",10[.]8[.]0[.]2,") {
        throw "$contract pinned OpenVPN server status did not confirm the negotiated client"
    }
    $openVpnConnectedVirtualAddress = "10.8.0.2"
    $clientStatusLine = ($openVpnStatusText -split "`r?`n" |
        Where-Object { $_ -match "^CLIENT_LIST,vpn[.]example[.]net," } |
        Select-Object -First 1)
    $clientStatusFields = $clientStatusLine -split ","
    if ($clientStatusFields.Count -lt 7 -or
        -not [long]::TryParse(
            $clientStatusFields[5],
            [ref]$openVpnConnectedServerBytesReceived) -or
        $openVpnConnectedServerBytesReceived -le 0L) {
        throw "$contract pinned OpenVPN server byte counters were unavailable"
    }

    $openVpnConnectedLog = Wait-ForLogPattern `
        "RBAT0007 (PASS|FAIL)" 20000
    if ($openVpnConnectedLog -notmatch `
            "RBAT0007 ACTIVE_OPENVPN starting=true foreground=true tun=true engine=true service=true vpn=true connected=true tunneledTraffic=true cleanup=true" -or
        $openVpnConnectedLog -notmatch `
            "RBAT0007 PASS phase=openvpn-connected-tun tests=4 uid=$packageUid" -or
        $openVpnConnectedLog -match "RBAT0007 FAIL") {
        throw "$contract OpenVPN connected-TUN acceptance did not reach the exact terminal PASS"
    }
    $postOpenVpnConnectedServices = Get-AdbOutput `
        "post-OpenVPN connected-TUN service cleanup audit" `
        @("shell", "dumpsys", "activity", "services", $targetPackage)
    if ($postOpenVpnConnectedServices -notmatch "(?m)^  [(]nothing[)]$") {
        throw "$contract connected OpenVPN service remained registered after stop"
    }

    try {
        Stop-OpenVpnManagementServer 41827 2000
    }
    catch {
        # The exact process remains owned and is force-closed below if needed.
    }
    if (-not $openVpnServerProcess.WaitForExit(10000)) {
        Stop-Process -Id $openVpnServerProcess.Id -Force
        $openVpnServerProcess.WaitForExit(5000) | Out-Null
    }
    $openVpnServerProcess = $null

    Get-AdbOutput `
        "revoke VPN consent" `
        @("shell", "cmd", "appops", "set", $targetPackage,
            "ACTIVATE_VPN", "ignore") | Out-Null
    Get-AdbOutput `
        "clear revocation log" @("shell", "logcat", "-c") | Out-Null
    Get-AdbOutput `
        "launch revocation verifier" `
        @(
            "shell", "am", "start", "-W",
            "-a", "app.devour.client.acceptance.VERIFY_REVOKED",
            "-n", "$targetPackage/.$($acceptanceActivity.Split('.')[-1])"
        ) | Out-Null
    $revocationLog = Wait-ForLogPattern `
        "RBAT0001 (PASS|FAIL)" 10000
    if ($revocationLog -notmatch `
            "RBAT0001 PASS phase=revocation tests=2 uid=$packageUid" -or
        $revocationLog -match "RBAT0001 FAIL") {
        throw "$contract consent revocation verification failed"
    }
    $revokedAppOps = Get-AdbOutput `
        "revoked VPN app-op query" `
        @("shell", "cmd", "appops", "get", $targetPackage,
            "ACTIVATE_VPN")
    if ($revokedAppOps -notmatch "ACTIVATE_VPN: ignore") {
        throw "$contract VPN consent was not revoked"
    }
    $finalServices = Get-AdbOutput `
        "final service cleanup audit" `
        @("shell", "dumpsys", "activity", "services", $targetPackage)
    if ($finalServices -notmatch "(?m)^  [(]nothing[)]$") {
        throw "$contract final service inventory is not empty"
    }

    $finalLog = Get-AdbOutput `
        "final device log audit" `
        @("shell", "logcat", "-d", "-v", "brief")
    [IO.File]::WriteAllText(
        $deviceLog,
        $runtimeLog + "`n" + $wireGuardLog + "`n" +
        $amneziaWireGuardLog + "`n" + $xrayReadyLog + "`n" +
        $xrayLog + "`n" + $hysteria2ReadyLog + "`n" +
        $hysteria2Log + "`n" + $openVpnReadyLog + "`n" +
        $openVpnLog + "`n" + $openVpnConnectedReadyLog + "`n" +
        $openVpnTrafficLog + "`n" + $openVpnConnectedLog + "`n" +
        $finalLog,
        [Text.UTF8Encoding]::new($false))
    if ($finalLog -match `
        "FATAL EXCEPTION|AndroidRuntime: FATAL|UnsatisfiedLinkError|RBAT000[1234567] FAIL") {
        throw "$contract final device log contains a fatal application diagnostic"
    }

    $sourceHashAfter = Get-Sha256 $sourceApk
    if ($sourceHashAfter -ne $sourceHashBefore) {
        throw "$contract production unsigned APK changed during emulator verification"
    }

    $evidence = [ordered]@{
        contract = $contract
        generatedAtUtc = [DateTime]::UtcNow.ToString("o")
        sourceDateEpoch = $sourceEpoch
        sourceApk = [ordered]@{
            path = $sourceApk
            bytes = $sourceBytes
            sha256 = $sourceHashBefore
            signed = $false
            package = $targetPackage
            api = [int]$expectedApi
            abi = $expectedAbi
            containsAcceptanceActivity = $false
        }
        emulatorTestApk = [ordered]@{
            path = $signedApk
            bytes = $signedBytes
            sha256 = $signedHash
            certificate = "NON_SECRET_EPHEMERAL_EMULATOR_TEST_ONLY"
            containsAcceptanceActivity = $true
            productionDeployable = $false
        }
        emulator = [ordered]@{
            serial = $deviceSerial
            api = [int]$api
            abi = $abi
            emulatorVersion = $expectedEmulatorVersion
            systemImage = "system-images;android-$expectedApi;default;$expectedAbi"
            systemImageRevision = [int]$expectedSystemImageRevision
            hardwareAccelerationRequired = $true
        }
        wireGuardUnderlayHandshake = [ordered]@{
            hostPort = $wireGuardHostPort
            bytes = $wireGuardHandshakeBytes
            expectedInitiationBytes = $wireGuardHandshakeBytesExpected
            sender = $wireGuardHandshakeSender
            bidirectionalHandshake = $false
            tunneledApplicationPacket = $false
        }
        amneziaWireGuardUnderlayHandshake = [ordered]@{
            hostPort = $amneziaWireGuardHostPort
            bytes = $amneziaWireGuardHandshakeBytes
            expectedInitiationBytes =
                $amneziaWireGuardHandshakeBytesExpected
            initiationPadding = $amneziaWireGuardInitiationPadding
            configuredHeaderLittleEndianHex =
                $amneziaWireGuardHeaderHex
            sender = $amneziaWireGuardHandshakeSender
            bidirectionalHandshake = $false
            tunneledApplicationPacket = $false
        }
        xrayRealityUnderlay = [ordered]@{
            hostPort = $xrayHostPort
            transport = "TCP_TLS"
            clientHelloBytes = $xrayClientHelloBytes
            minimumExpectedBytes = $minimumXrayClientHelloBytes
            firstRecordTypeHex = "16"
            sender = $xrayUnderlaySender
            generatedByExternalUidTunneledPacket = $true
            bidirectionalProtocolHandshake = $false
        }
        hysteria2Underlay = [ordered]@{
            hostPort = $hysteria2HostPort
            transport = "UDP_QUIC"
            initialBytes = $hysteria2InitialBytes
            minimumExpectedBytes = $minimumHysteria2InitialBytes
            firstByteHex = $hysteria2FirstByteHex
            sender = $hysteria2UnderlaySender
            generatedByExternalUidTunneledPacket = $true
            bidirectionalProtocolHandshake = $false
        }
        openVpnUnderlay = [ordered]@{
            hostPort = $openVpnHostPort
            transport = "UDP_OPENVPN"
            datagramBytes = $openVpnDatagramBytes
            minimumExpectedBytes = $minimumOpenVpnDatagramBytes
            firstByteHex = $openVpnFirstByteHex
            hardResetOpcodeAccepted = $true
            sender = $openVpnUnderlaySender
            nativeClientStarted = $true
            socketProtectedAndBound = $true
            connected = $false
            tunnelEstablished = $false
            bidirectionalProtocolHandshake = $false
            credentials =
                "NON_SECRET_ONE_USE_IN_MEMORY_EMULATOR_TEST_ONLY"
        }
        openVpnConnectedTun = [ordered]@{
            hostPort = $openVpnConnectedHostPort
            transport = "UDP_OPENVPN"
            server = [ordered]@{
                contract = $openVpnServerManifestObject.contract
                version = $openVpnServerManifestObject.version
                sourceCommit =
                    $openVpnServerManifestObject.sourceCommit
                executable = $openVpnServer
                bytes = (Get-Item -LiteralPath $openVpnServer).Length
                sha256 = Get-Sha256 $openVpnServer
                signature = "VALID_PINNED_OPENVPN_INC"
                hostNetworkMutation = $false
                device = "null"
            }
            credentials =
                "NON_SECRET_ONE_USE_IN_MEMORY_AND_DELETED_AFTER_RUN"
            socketProtectedAndBound = $true
            connected = $true
            tunnelEstablished = $true
            vpnTransportOwnedByPackageUid = $true
            virtualAddress = $openVpnConnectedVirtualAddress
            tunneledApplicationPacketSubmitted = $true
            serverBytesReceived = $openVpnConnectedServerBytesReceived
            bidirectionalApplicationResponse = $false
        }
        tests = @(
            "Qt activity cold launch/top-resumed/no-fatal-log",
            "normal package UID/API/ABI identity",
            "WireGuard/AmneziaWG/sing-box/OpenVPN3 JNI load",
            "visible system VPN consent dialog and positive action",
            "foreground VpnService STARTING/foreground ownership",
            "missing-profile SYSTEM_FAILURE/FAILED fail-closed cleanup",
            "no active notification/service/VPN transport after failure",
            "production underlay monitor and one-use route capability",
            "WireGuard prepared start to ACTIVE TUN/engine/notification/VPN transport",
            "host-observed 148-byte outbound WireGuard handshake initiation",
            "WireGuard ACTIVE-to-STOPPING-to-READY cleanup",
            "AmneziaWG prepared start to ACTIVE TUN/engine/notification/VPN transport",
            "host-observed 164-byte outbound AmneziaWG handshake initiation with configured header",
            "AmneziaWG ACTIVE-to-STOPPING-to-READY cleanup",
            "Xray/Reality prepared start to ACTIVE TUN/engine/notification/VPN transport",
            "external shell UID tunneled TCP caused host-observed Xray/Reality TLS ClientHello",
            "Xray/Reality ACTIVE-to-STOPPING-to-READY cleanup",
            "Hysteria2 prepared start to ACTIVE TUN/engine/notification/VPN transport",
            "external shell UID tunneled UDP caused host-observed Hysteria2 QUIC Initial",
            "Hysteria2 ACTIVE-to-STOPPING-to-READY cleanup",
            "OpenVPN3 parsed one-use in-memory test PKI and remained STARTING without a server",
            "OpenVPN3 protected/bound the exact numeric underlay socket",
            "host-observed outbound OpenVPN3 native UDP datagram",
            "OpenVPN3 STARTING-to-STOPPING-to-READY fail-closed cleanup without TUN/VPN",
            "pinned signed OpenVPN 2.7.5 dev-null test server readiness",
            "OpenVPN3 TLS/data-channel negotiation to native CONNECTED",
            "server-driven OpenVPN TUN and package-owned Android VPN transport",
            "OpenVPN tunneled application packet submission with server byte counters",
            "OpenVPN ACTIVE-to-STOPPING-to-READY cleanup",
            "VPN consent revocation to CONSENT_REQUIRED"
        )
        verdict = $verdict
    }
    $evidencePath = Join-Path $runRoot "rbat0001-evidence.json"
    [IO.File]::WriteAllText(
        $evidencePath,
        ($evidence | ConvertTo-Json -Depth 8),
        [Text.UTF8Encoding]::new($false))
    $succeeded = $true

    Write-Host "RBAT0001 PASS"
    Write-Host "Evidence: $evidencePath"
    Write-Host "Source APK SHA-256: $sourceHashBefore"
    Write-Host "Test APK SHA-256: $signedHash"
    Write-Host "Verdict: $verdict"
}
catch {
    $failureRecord = $_
    $failureLogPath = Join-Path $runRoot "failure-device.logcat.txt"
    if ($deviceSerial.Length -gt 0 -and
        (Test-Path -LiteralPath $adb -PathType Leaf)) {
        $failureLogErrorActionPreference = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        $failureLogLines = @(
            & $adb -s $deviceSerial shell logcat -d -v brief 2>&1)
        [IO.File]::WriteAllText(
            $failureLogPath,
            ($failureLogLines -join "`n"),
            [Text.UTF8Encoding]::new($false))
        $ErrorActionPreference = $failureLogErrorActionPreference
    }
    Write-Host "RBAT0001/RBAT0002/RBAT0003/RBAT0004/RBAT0005/RBAT0006/RBAT0007 VERIFIER FAILURE"
    Write-Host $failureRecord.Exception.Message
    Write-Host "Failure log: $failureLogPath"
    [IO.File]::WriteAllText(
        (Join-Path $runRoot "failure-verifier.txt"),
        $failureRecord.Exception.ToString(),
        [Text.UTF8Encoding]::new($false))
    throw
}
finally {
    $cleanupErrorActionPreference = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    if (Test-Path -LiteralPath $keystore -PathType Leaf) {
        [IO.File]::Delete($keystore)
    }
    if ($null -ne $openVpnServerProcess -and
        -not $openVpnServerProcess.HasExited) {
        Stop-Process `
            -Id $openVpnServerProcess.Id `
            -Force `
            -ErrorAction Continue
        $openVpnServerProcess.WaitForExit(5000) | Out-Null
    }
    foreach ($credentialPath in @(
            $openVpnTestCa,
            $openVpnTestCertificate,
            $openVpnTestPrivateKey)) {
        if (Test-Path -LiteralPath $credentialPath -PathType Leaf) {
            [IO.File]::Delete($credentialPath)
        }
    }
    if ($null -ne $udpListener) {
        $udpListener.Close()
        $udpListener = $null
    }
    if ($null -ne $acceptedTcpClient) {
        $acceptedTcpClient.Close()
        $acceptedTcpClient = $null
    }
    if ($null -ne $tcpListener) {
        $tcpListener.Stop()
        $tcpListener = $null
    }
    if ($deviceSerial.Length -gt 0 -and $installedByVerifier -and
        ($CleanupInstalledPackage -or
            ($ownedEmulator -and -not $KeepOwnedEmulator))) {
        @(& $adb -s $deviceSerial uninstall $targetPackage 2>&1) |
            ForEach-Object { Write-Host $_ }
    }
    if ($ownedEmulator -and -not $KeepOwnedEmulator) {
        @(& $adb -s $deviceSerial emu kill 2>&1) |
            ForEach-Object { Write-Host $_ }
        if ($ownedEmulatorProcess -and
            -not $ownedEmulatorProcess.HasExited) {
            if (-not $ownedEmulatorProcess.WaitForExit(15000)) {
                Stop-Process `
                    -Id $ownedEmulatorProcess.Id `
                    -Force `
                    -ErrorAction Continue
                $ownedEmulatorProcess.WaitForExit(5000) | Out-Null
            }
        }
        if ($ownedAvdHome.Length -gt 0 -and
            (Test-Path -LiteralPath $ownedAvdHome -PathType Container)) {
            $resolvedAvdHome = [IO.Path]::GetFullPath($ownedAvdHome)
            $runRootPrefix = $runRoot.TrimEnd(
                [IO.Path]::DirectorySeparatorChar,
                [IO.Path]::AltDirectorySeparatorChar) +
                [IO.Path]::DirectorySeparatorChar
            if ($resolvedAvdHome.StartsWith(
                    $runRootPrefix,
                    [StringComparison]::OrdinalIgnoreCase)) {
                Remove-OwnedAvdHomeWithRetry $resolvedAvdHome 15
            }
            else {
                Write-Warning `
                    "$contract refused unsafe AVD cleanup: $resolvedAvdHome"
            }
        }
    }
    $env:JAVA_HOME = $previousJavaHome
    $env:ANDROID_SDK_ROOT = $previousAndroidSdkRoot
    $env:ANDROID_HOME = $previousAndroidHome
    $env:GRADLE_OPTS = $previousGradleOpts
    $env:ANDROID_AVD_HOME = $previousAvdHome
    $ErrorActionPreference = $cleanupErrorActionPreference
}

if (-not $succeeded) {
    exit 1
}
