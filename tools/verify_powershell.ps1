$ErrorActionPreference = 'Stop'
$scripts = @(Get-ChildItem -LiteralPath tools,'.github/scripts' -Filter '*.ps1' -Recurse -File)
foreach ($script in $scripts) {
    $tokens = $null
    $parseErrors = $null
    $null = [System.Management.Automation.Language.Parser]::ParseFile($script.FullName, [ref]$tokens, [ref]$parseErrors)
    if ($parseErrors.Count) { throw ($parseErrors | ForEach-Object { "$($script.Name):$($_.Extent.StartLineNumber): $($_.Message)" } | Out-String) }
}
Write-Output "Parsed $($scripts.Count) PowerShell scripts."
