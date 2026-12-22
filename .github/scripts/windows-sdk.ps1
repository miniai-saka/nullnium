$ErrorActionPreference = 'Stop'
if (!$IsWindows -or $env:GITHUB_ACTIONS -ne 'true' -or $env:NULLNIUM_RUNNER_ENVIRONMENT -ne 'github-hosted') {
    throw 'SDK installation is restricted to an ephemeral GitHub-hosted Windows runner.'
}
$sdk = (Get-Content -LiteralPath chromium.lock.json -Raw | ConvertFrom-Json).windows_sdk
$sdkRoot = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits/10'
$version = $sdk.directory_version
$required = @(
    "Include/$version/um/Windows.h", "Include/$version/shared/winerror.h",
    "Include/$version/ucrt/stdio.h", "Include/$version/winrt/windows.foundation.h",
    "Lib/$version/um/x64/kernel32.lib", "Lib/$version/um/x86/kernel32.lib",
    "Lib/$version/ucrt/x64/ucrt.lib", "Lib/$version/ucrt/x86/ucrt.lib",
    "bin/$version/x64/rc.exe", "bin/$version/x64/midl.exe", 'Debuggers/x64/dbghelp.dll'
)
function Test-SdkComplete {
    foreach ($relative in $required) {
        if (!(Test-Path -LiteralPath (Join-Path $sdkRoot $relative) -PathType Leaf)) { return $false }
    }
    $debugger = (Get-Item -LiteralPath (Join-Path $sdkRoot 'Debuggers/x64/dbghelp.dll')).VersionInfo
    $debuggerVersion = [version]::new($debugger.FileMajorPart, $debugger.FileMinorPart, $debugger.FileBuildPart, $debugger.FilePrivatePart)
    return $debuggerVersion -ge [version]'10.0.26100.3323'
}
if (Test-SdkComplete) {
    Write-Output "Required Windows SDK $version and debugging tools are already installed."
    exit 0
}
$installer = Join-Path $env:RUNNER_TEMP 'nullnium-winsdksetup.exe'
Invoke-WebRequest -Uri $sdk.installer_url -OutFile $installer -MaximumRetryCount 3 -RetryIntervalSec 5
if ((Get-FileHash -LiteralPath $installer -Algorithm SHA256).Hash -ne $sdk.installer_sha256) {
    throw 'Windows SDK installer checksum did not match the pinned Microsoft package manifest.'
}
$signature = Get-AuthenticodeSignature -LiteralPath $installer
if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation(?:,|$)') {
    throw 'Windows SDK installer does not have a valid Microsoft signature.'
}
Write-Output "Installing Windows SDK $($sdk.version) desktop tools and debuggers."
$null = New-Item -ItemType Directory -Force build
$sdkLog = Join-Path (Get-Location) 'build/windows-sdk-install.log'
$arguments = @('/quiet', '/norestart', '/ceip', 'off', '/log', ('"{0}"' -f $sdkLog), '/features') + @($sdk.features)
$process = Start-Process -FilePath $installer -ArgumentList $arguments -WindowStyle Hidden -Wait -PassThru
if ($process.ExitCode -notin @(0,3010)) {
    if (Test-Path -LiteralPath $sdkLog) { Get-Content -LiteralPath $sdkLog -Tail 80 }
    throw "Windows SDK installation failed: $($process.ExitCode)"
}
if (!(Test-SdkComplete)) { throw "Windows SDK $version headers, libraries, tools or debuggers are incomplete." }
Write-Output "Verified Windows SDK $version headers, x86/x64 libraries, tools and debuggers."
