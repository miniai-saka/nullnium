param([Parameter(Mandatory=$true)][string]$Rid)
$ErrorActionPreference = 'Stop'
$env:CGO_ENABLED = '0'
$destination = Join-Path (Get-Location) 'build/components'
New-Item -ItemType Directory -Force $destination | Out-Null
dotnet publish vpn/Nullnium.Vpn.csproj -c Release -r $Rid -o $destination -p:DebugType=none -p:DebugSymbols=false
if ($LASTEXITCODE) { throw 'VPN runtime compilation failed' }
$suffix = if ($IsWindows) { '.exe' } else { '' }
& (Join-Path $destination "nullnium-vpn$suffix") --self-test
if ($LASTEXITCODE) { throw 'VPN runtime self-test failed' }
Push-Location netstack
try {
    go test ./...
    if ($LASTEXITCODE) { throw 'Networking tests failed' }
    go build -trimpath -ldflags '-s -w' -o (Join-Path $destination "nullnium-netstack$suffix") .
    if ($LASTEXITCODE) { throw 'Networking compilation failed' }
} finally { Pop-Location }
cargo test --locked --manifest-path hashes/Cargo.toml
if ($LASTEXITCODE) { throw 'Hash tests failed' }
cargo build --locked --release --manifest-path hashes/Cargo.toml
if ($LASTEXITCODE) { throw 'Hash compilation failed' }
$hash = if ($IsWindows) { 'nullnium_hashes.dll' } else { 'libnullnium_hashes.so' }
Copy-Item -LiteralPath "hashes/target/release/$hash" -Destination $destination
Push-Location portable
try {
    go test ./...
    if ($LASTEXITCODE) { throw 'Portable tests failed' }
    $link = if ($IsWindows) { '-s -w -H=windowsgui' } else { '-s -w' }
    go build -trimpath -ldflags $link -o (Join-Path $destination "launcher$suffix") .
    if ($LASTEXITCODE) { throw 'Portable compilation failed' }
} finally { Pop-Location }
Copy-Item LICENSE,THIRD_PARTY_NOTICES.md $destination
Copy-Item -Recurse licenses (Join-Path $destination 'licenses')
python tools/dependency_licenses.py (Join-Path $destination 'licenses')
if ($LASTEXITCODE) { throw 'Runtime license collection failed' }
python tools/module_licenses.py portable (Join-Path $destination 'licenses')
if ($LASTEXITCODE) { throw 'Portable license collection failed' }
python tools/hash_licenses.py (Join-Path $destination 'licenses')
if ($LASTEXITCODE) { throw 'Hash license collection failed' }
