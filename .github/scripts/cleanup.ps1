$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:NULLNIUM_RUNNER_ENVIRONMENT -ne 'github-hosted') {
    throw 'Cleanup is restricted to an ephemeral GitHub-hosted runner.'
}
if ($IsWindows) {
    try {
        Set-MpPreference -DisableRealtimeMonitoring $true
        Write-Output 'Disabled Windows Defender real-time monitoring.'
        foreach ($exclusion in @('D:\nullnium-build', 'C:\hostedtoolcache', 'D:\a')) {
            if (Test-Path -LiteralPath $exclusion) {
                Add-MpPreference -ExclusionPath $exclusion
                Write-Output "Added Windows Defender exclusion: $exclusion"
            }
        }
    } catch {
        Write-Output "Could not reconfigure Windows Defender: $_"
    }
    $targets = @('C:\Android', 'C:\Program Files\Android', 'C:\ghcup',
        'C:\hostedtoolcache\windows\CodeQL', 'C:\hostedtoolcache\CodeQL',
        'C:\Program Files\Java', 'C:\SeleniumWebDrivers')
    foreach ($candidate in $targets) {
        if (!(Test-Path -LiteralPath $candidate)) { continue }
        $resolved = (Resolve-Path -LiteralPath $candidate).ProviderPath.TrimEnd('\')
        if ($resolved -ne $candidate.TrimEnd('\')) { throw "Unexpected cleanup path: $resolved" }
        Write-Output "Removing unused runner tools: $resolved"
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
} else {
    $targets = @('/usr/local/lib/android', '/opt/ghc', '/opt/hostedtoolcache/CodeQL', '/usr/share/swift')
    foreach ($candidate in $targets) {
        if (!(Test-Path -LiteralPath $candidate)) { continue }
        $resolved = (Resolve-Path -LiteralPath $candidate).ProviderPath.TrimEnd('/')
        if ($resolved -ne $candidate.TrimEnd('/')) { throw "Unexpected cleanup path: $resolved" }
        Write-Output "Removing unused runner tools: $resolved"
        & sudo rm -rf -- $resolved
        if ($LASTEXITCODE) { throw "Could not clean $resolved" }
    }
    & sudo apt-get clean
}
