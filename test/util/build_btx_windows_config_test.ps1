# Copyright (c) 2026 The BTX Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php.

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

# Load the real resolver and its four required call sites without running dependency
# installation, the Visual Studio toolchain, or the daemon smoke test.
$source = Join-Path $PSScriptRoot "../../contrib/devtools/build-btx-windows.ps1"
$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($source, [ref]$tokens, [ref]$errors)
if ($errors.Count -ne 0) {
    throw ($errors -join [Environment]::NewLine)
}
$definitions = $ast.FindAll({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
        $node.Name -in @("Fail", "Get-BinaryPath")
}, $false)
. ([scriptblock]::Create(($definitions | ForEach-Object { $_.Extent.Text }) -join [Environment]::NewLine))
$calls = $ast.FindAll({
    param($node)
    $node -is [System.Management.Automation.Language.CommandAst] -and
        $node.GetCommandName() -eq 'Get-BinaryPath' -and
        $node.Extent.Text -match '-Name "(btxd|btx-cli)"'
}, $true)
if ($calls.Count -ne 4) {
    throw "Expected two smoke and two reporting binary lookups, found $($calls.Count)"
}
$smokeCall = $ast.Find({
    param($node)
    $node -is [System.Management.Automation.Language.CommandAst] -and
        $node.GetCommandName() -eq 'Invoke-SmokeTest'
}, $false)

function Test-Selection {
    param([string]$Label, [string]$Configuration, [string[]]$Fixtures, [switch]$Missing)
    $BuildRoot = Join-Path ([IO.Path]::GetTempPath()) "btx-win-config-$([guid]::NewGuid())"
    $BuildDir = $BuildRoot
    $matched = @()
    try {
        foreach ($fixture in $Fixtures) {
            $binary = Join-Path $BuildRoot $fixture
            New-Item -Path (Split-Path $binary -Parent) -ItemType Directory -Force | Out-Null
            Set-Content -LiteralPath $binary -Value "fixture" -Encoding Ascii
        }
        foreach ($call in $calls) {
            if ($call.Extent.Text -match '-Name "(btxd|btx-cli)"') {
                $expected = "bin/$Configuration/$($Matches[1]).exe"
            }
            try {
                $selected = & ([scriptblock]::Create($call.Extent.Text))
                $selected = $selected.Substring($BuildRoot.Length + 1).Replace('\', '/')
                $matched += $selected
            } catch {
                if ($_.Exception.Message -notmatch 'Expected .*binary was not produced') {
                    throw
                }
                $matched += "missing"
            }
            $want = if ($Missing) { "missing" } else { $expected }
            if ($matched[-1] -ne $want) {
                $script:failures++
            }
        }
        Write-Output "${Label}: expected=$Configuration missing=$Missing lookups=$($matched -join ',')"
    } finally {
        Remove-Item -LiteralPath $BuildRoot -Recurse -Force
    }
}

$failures = 0
Test-Selection "release-control" Release @("bin/Release/btxd.exe", "bin/Release/btx-cli.exe")
Test-Selection "debug-with-stale-outputs" Debug @(
    "bin/btxd.exe", "bin/btx-cli.exe", "bin/Release/btxd.exe", "bin/Release/btx-cli.exe",
    "bin/Debug/btxd.exe", "bin/Debug/btx-cli.exe"
)
Test-Selection "relwithdebinfo-with-stale-release" RelWithDebInfo @(
    "bin/Release/btxd.exe", "bin/Release/btx-cli.exe", "bin/RelWithDebInfo/btxd.exe", "bin/RelWithDebInfo/btx-cli.exe"
)
Test-Selection "absent-debug" Debug @("bin/Release/btxd.exe", "bin/Release/btx-cli.exe") -Missing
if ($null -eq $smokeCall -or $smokeCall.Extent.Text -notmatch '-Configuration \$Configuration\b') {
    $failures++
    Write-Output "smoke-call: selected configuration is absent"
} else {
    Write-Output "smoke-call: selected configuration is passed"
}
Write-Output "wrong lookups or forwarding checks: $failures"
if ($failures -ne 0) {
    exit 1
}
