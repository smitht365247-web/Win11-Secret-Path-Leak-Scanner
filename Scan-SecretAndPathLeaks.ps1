<#
.SYNOPSIS
    Hardened v1.2: Strictly read-only scanner for leaked API keys/tokens and
    hardcoded Windows user paths across code and config files (PS 5.1 compatible).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$TargetPath,

    [Parameter(Mandatory = $false)]
    [string]$OutputFolder = $PSScriptRoot,

    [Parameter(Mandatory = $false)]
    [switch]$FailOnFindings
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Export-ToolkitCsv {
    param(
        [AllowNull()] [object]$Rows,
        [Parameter(Mandatory = $true)] [string]$LiteralPath,
        [Parameter(Mandatory = $true)] [string[]]$Columns
    )
    $outDir = Split-Path -Parent $LiteralPath
    if ($outDir -and -not (Test-Path -LiteralPath $outDir)) {
        New-Item -ItemType Directory -Path $outDir -Force | Out-Null
    }
    $data = @()
    if ($null -ne $Rows) {
        $data = @($Rows | Where-Object { $null -ne $_ })
    }
    if ($data.Count -eq 0) {
        $header = ($Columns | ForEach-Object { '"' + (($_ -replace '"', '""')) + '"' }) -join ','
        $utf8WithBom = New-Object System.Text.UTF8Encoding $true
        [System.IO.File]::WriteAllText($LiteralPath, $header + "`r`n", $utf8WithBom)
        return
    }
    $data | Select-Object -Property $Columns | Export-Csv -LiteralPath $LiteralPath -NoTypeInformation -Encoding UTF8
}

function Protect-Snippet {
    param([string]$MatchedValue, [string]$Category)
    if ($Category -eq "HARDCODED_USER_PATH") {
        return $MatchedValue
    }
    if ([string]::IsNullOrEmpty($MatchedValue)) { return "[MASKED]" }
    if ($MatchedValue.Length -le 6) { return "[MASKED]" }
    return ($MatchedValue.Substring(0, 6) + "...[MASKED]")
}

if ($TargetPath -match '^[A-Za-z]:$') { $TargetPath += '\' }
if (-not (Test-Path -LiteralPath $TargetPath -PathType Container)) {
    Write-Host "ERROR: TargetPath not found: $TargetPath" -ForegroundColor Red
    exit 2
}
$resolvedTarget = (Resolve-Path -LiteralPath $TargetPath).ProviderPath
$scanRoot = if ($resolvedTarget -match '^[A-Za-z]:$') { $resolvedTarget + '\' } else { $resolvedTarget }

if ($OutputFolder -match '^[A-Za-z]:$') { $OutputFolder += '\' }
if (-not (Test-Path -LiteralPath $OutputFolder -PathType Container)) {
    New-Item -ItemType Directory -Path $OutputFolder -Force | Out-Null
}
$OutputFolder = (Resolve-Path -LiteralPath $OutputFolder).ProviderPath

$allowedExts = @(".ps1", ".psm1", ".py", ".json", ".md", ".env", ".bat", ".yaml", ".yml", ".toml", ".ini", ".js", ".ts")

$rules = @(
    @{ RuleId = "ANTHROPIC_KEY";        Category = "SECRET";              Regex = 'sk-ant-[A-Za-z0-9_-]{20,}' },
    @{ RuleId = "OPENAI_KEY";           Category = "SECRET";              Regex = 'sk-(?:proj-)?[A-Za-z0-9_-]{20,}' },
    @{ RuleId = "GITHUB_TOKEN";         Category = "SECRET";              Regex = '(?:ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})' },
    @{ RuleId = "GOOGLE_API_KEY";       Category = "SECRET";              Regex = 'AIza[0-9A-Za-z_-]{30,}' },
    @{ RuleId = "HUGGINGFACE_TOKEN";    Category = "SECRET";              Regex = 'hf_[A-Za-z0-9]{20,}' },
    @{ RuleId = "AWS_ACCESS_KEY";       Category = "SECRET";              Regex = 'AKIA[0-9A-Z]{16}' },
    @{ RuleId = "PRIVATE_KEY_BLOCK";    Category = "SECRET";              Regex = '-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----' },
    @{ RuleId = "GENERIC_TOKEN_ASSIGN"; Category = "SECRET";              Regex = '(?i)["'']?[A-Za-z0-9_]*?(?:api_?key|access_?token|auth_?token|secret_?key|client_?secret|private_?key|token)["'']?\s*[:=]\s*["'']?([A-Za-z0-9_\-\.\/\+]{16,})["'']?' },
    @{ RuleId = "WIN_USER_PATH";        Category = "HARDCODED_USER_PATH"; Regex = '(?i)[A-Za-z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/)[^\\/\s"''<>|]+' }
)

Write-Host "Scanning for leaked API keys/tokens and hardcoded user paths in: $scanRoot" -ForegroundColor Cyan

$skipDirRegex = '(?i)(^|[\\/])(\.git|node_modules|venv|\.venv|dist)([\\/]|$)'
$maxFileBytes = 5242880
$maxLineLen = 5000
$regexTimeout = [TimeSpan]::FromSeconds(1)

$files = @(Get-ChildItem -LiteralPath $scanRoot -File -Recurse -Force -ErrorAction SilentlyContinue | Where-Object {
    ($_.Length -le $maxFileBytes) -and
    ($_.FullName -notmatch $skipDirRegex) -and
    (($allowedExts -contains $_.Extension.ToLowerInvariant()) -or ($_.Name -like ".env*"))
})

$findings = New-Object System.Collections.Generic.List[object]
$unreadableCount = 0

foreach ($f in $files) {
    $lines = $null
    try {
        $lines = @(Get-Content -LiteralPath $f.FullName -Encoding UTF8 -ErrorAction Stop)
    } catch {
        $unreadableCount++
        Write-Warning "Could not read '$($f.FullName)': $($_.Exception.Message)"
        continue
    }

    $lineNum = 0
    foreach ($line in $lines) {
        $lineNum++
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        if ($line.Length -gt $maxLineLen) { continue }
        foreach ($r in $rules) {
            try {
                $matchesFound = [regex]::Matches($line, $r.Regex, [System.Text.RegularExpressions.RegexOptions]::None, $regexTimeout)
            } catch [System.Text.RegularExpressions.RegexMatchTimeoutException] {
                continue
            }
            foreach ($m in $matchesFound) {
                $val = $m.Value
                if ($val -like "*REDACTED*" -or $val -like "*MASKED*" -or $val -like "*YOUR_*") { continue }
                if ($r.RuleId -eq "OPENAI_KEY" -and $val -like "sk-ant-*") { continue }
                $findings.Add([PSCustomObject]@{
                    Category      = $r.Category
                    RuleId        = $r.RuleId
                    FilePath      = $f.FullName
                    LineNumber    = $lineNum
                    MaskedPreview = (Protect-Snippet -MatchedValue $val -Category $r.Category)
                })
            }
        }
    }
}

$stamp = Get-Date -Format "yyyyMMdd_HHmmss"
$reportCsv = Join-Path $OutputFolder ("secret_path_leak_report_{0}.csv" -f $stamp)
Export-ToolkitCsv -Rows $findings -LiteralPath $reportCsv -Columns @("Category", "RuleId", "FilePath", "LineNumber", "MaskedPreview")

Write-Host ""
Write-Host ("Scanned {0} file(s) | Unreadable: {1} | Findings: {2}" -f $files.Count, $unreadableCount, $findings.Count) -ForegroundColor $(if ($findings.Count -gt 0 -or $unreadableCount -gt 0) { "Yellow" } else { "Green" })
if ($findings.Count -gt 0) {
    $findings | Format-Table Category, RuleId, LineNumber, MaskedPreview, FilePath -AutoSize | Out-String | Write-Host
}
Write-Host "CSV Report: $reportCsv" -ForegroundColor Green

if ($FailOnFindings -and $findings.Count -gt 0) {
    Write-Warning "Leaks detected and -FailOnFindings was specified. Exiting with code 1."
    exit 1
}
exit 0
