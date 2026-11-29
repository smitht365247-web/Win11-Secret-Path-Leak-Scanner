<#
.SYNOPSIS
    Hardened v1.2 (r3): Strictly read-only scanner for leaked API keys/tokens and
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

function ConvertTo-SafeCsvText {
    # Stops Excel from treating a cell that starts with = + - @ as a formula
    param([AllowNull()] [string]$Text)
    if ($null -eq $Text) { return "" }
    if ($Text -match '^[=+\-@\t\r]') { return "'" + $Text }
    return $Text
}

function Mask-UserPathString {
    param([AllowNull()] [string]$PathText)
    if ([string]::IsNullOrEmpty($PathText)) { return "" }
    $r = [regex]::Replace($PathText, '(?i)([A-Za-z]:(?:\\+|/)Users(?:\\+|/))([^\\/"''\r\n]+)', '$1[USER]')
    $r = [regex]::Replace($r, '(?i)((?:^|[\\/])home(?:\\+|/))([^\\/"''\r\n]+)', '$1[USER]')
    return $r
}

function Protect-Snippet {
    param([string]$MatchedValue, [string]$Category)
    if ([string]::IsNullOrEmpty($MatchedValue)) { return "[MASKED]" }
    if ($Category -eq "HARDCODED_USER_PATH") {
        return (Mask-UserPathString $MatchedValue)
    }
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

if ([string]::IsNullOrWhiteSpace($OutputFolder)) { $OutputFolder = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).ProviderPath } }
if ($OutputFolder -match '^[A-Za-z]:$') { $OutputFolder += '\' }
if (-not (Test-Path -LiteralPath $OutputFolder -PathType Container)) {
    New-Item -ItemType Directory -Path $OutputFolder -Force | Out-Null
}
$OutputFolder = (Resolve-Path -LiteralPath $OutputFolder).ProviderPath

$allowedExts = @(".ps1", ".psm1", ".psd1", ".py", ".ipynb", ".json", ".jsonc", ".md", ".txt", ".env", ".bat", ".cmd", ".sh",
    ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".config", ".xml", ".properties", ".js", ".mjs", ".cjs", ".jsx",
    ".ts", ".tsx", ".cs", ".go", ".java", ".kt", ".rb", ".php", ".rs", ".sql", ".tf", ".tfvars", ".pem", ".key")
$allowedNames = @(".npmrc", ".pypirc", ".netrc", "_netrc", ".git-credentials", "credentials", "Dockerfile")

$rules = @(
    @{ RuleId = "ANTHROPIC_KEY";        Category = "SECRET";              Regex = 'sk-ant-[A-Za-z0-9_-]{20,}' },
    @{ RuleId = "OPENAI_KEY";           Category = "SECRET";              Regex = '(?<![A-Za-z0-9])sk-(?:proj-)?[A-Za-z0-9_-]{20,}' },
    @{ RuleId = "GITHUB_TOKEN";         Category = "SECRET";              Regex = '(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})' },
    @{ RuleId = "GITLAB_TOKEN";         Category = "SECRET";              Regex = 'glpat-[A-Za-z0-9_-]{20,}' },
    @{ RuleId = "STRIPE_KEY";           Category = "SECRET";              Regex = '(?<![A-Za-z0-9])(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}' },
    @{ RuleId = "SLACK_TOKEN";          Category = "SECRET";              Regex = '(?:xox[abprs]-[A-Za-z0-9-]{10,}|xapp-[A-Za-z0-9-]{10,}|hooks\.slack\.com/services/[A-Za-z0-9/]{20,})' },
    @{ RuleId = "JWT";                  Category = "SECRET";              Regex = 'eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}' },
    @{ RuleId = "URL_PASSWORD";         Category = "SECRET";              Regex = '(?i)\b[a-z][a-z0-9+.-]{1,20}://[^\s:/@"''<>]+:[^\s/@"''<>]{3,}@[^\s/"''<>]+' },
    @{ RuleId = "AWS_SECRET_KEY";       Category = "SECRET";              Regex = '(?i)aws_?secret_?access_?key["'']?\s*[:=]\s*["'']?([A-Za-z0-9/+=]{40})' },
    @{ RuleId = "GOOGLE_API_KEY";       Category = "SECRET";              Regex = 'AIza[0-9A-Za-z_-]{30,}' },
    @{ RuleId = "HUGGINGFACE_TOKEN";    Category = "SECRET";              Regex = 'hf_[A-Za-z0-9]{20,}' },
    @{ RuleId = "AWS_ACCESS_KEY";       Category = "SECRET";              Regex = '(?:AKIA|ASIA)[0-9A-Z]{16}' },
    @{ RuleId = "PRIVATE_KEY_BLOCK";    Category = "SECRET";              Regex = '-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----' },
    @{ RuleId = "GENERIC_TOKEN_ASSIGN"; Category = "SECRET";              Regex = '(?i)["'']?[A-Za-z0-9_]*?(?:api_?key|access_?token|auth_?token|secret_?key|client_?secret|private_?key|token)["'']?\s*[:=]\s*["'']?([A-Za-z0-9_\-\.\/\+]{16,})["'']?' },
    @{ RuleId = "WIN_USER_PATH";        Category = "HARDCODED_USER_PATH"; Regex = '(?i)[A-Za-z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/)[^\\/\s"''<>|]+' }
)

Write-Host "Scanning for leaked API keys/tokens and hardcoded user paths in: $scanRoot" -ForegroundColor Cyan

$skipDirNames = @(".git", "node_modules", "venv", ".venv", "dist", "__pycache__")
$maxFileBytes = 5242880
$chunkLen = 4000
$chunkOverlap = 400
$regexTimeout = [TimeSpan]::FromSeconds(1)

# Walk the folder tree without following junctions or folder symlinks (avoids loops and scanning
# outside the target). Skip-folder names are checked only inside the target, so scanning a project
# that itself lives under a folder called "dist" still works.
$files = New-Object System.Collections.Generic.List[System.IO.FileInfo]
$skippedLarge = 0
$unreadableFolders = 0
$stack = New-Object 'System.Collections.Generic.Stack[System.IO.DirectoryInfo]'
$stack.Push((New-Object System.IO.DirectoryInfo -ArgumentList $scanRoot))
while ($stack.Count -gt 0) {
    $dir = $stack.Pop()
    $entries = $null
    try { $entries = @($dir.EnumerateFileSystemInfos()) } catch { $unreadableFolders++; continue }
    foreach ($e in $entries) {
        if (($e.Attributes -band [System.IO.FileAttributes]::Directory) -ne 0) {
            if (($e.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
            if ($skipDirNames -contains $e.Name) { continue }
            $stack.Push([System.IO.DirectoryInfo]$e)
            continue
        }
        $fi = [System.IO.FileInfo]$e
        $ext = $fi.Extension.ToLowerInvariant()
        if (-not (($allowedExts -contains $ext) -or ($allowedNames -contains $fi.Name) -or ($fi.Name -like ".env*"))) { continue }
        if ($fi.Length -gt $maxFileBytes) { $skippedLarge++; continue }
        $files.Add($fi)
    }
}

$findings = New-Object System.Collections.Generic.List[object]
$unreadableCount = 0
$longLines = 0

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
        # Very long lines (minified JS, one-line JSON) are scanned in overlapping pieces instead of skipped
        $pieces = New-Object System.Collections.Generic.List[object]
        if ($line.Length -le ($chunkLen + $chunkOverlap)) {
            $pieces.Add(@(0, $line))
        } else {
            $longLines++
            for ($start = 0; $start -lt $line.Length; $start += $chunkLen) {
                $len = [Math]::Min($chunkLen + $chunkOverlap, $line.Length - $start)
                $pieces.Add(@($start, $line.Substring($start, $len)))
            }
        }
        $seen = New-Object 'System.Collections.Generic.HashSet[string]'
        foreach ($piece in $pieces) {
            foreach ($r in $rules) {
                try {
                    $matchesFound = [regex]::Matches($piece[1], $r.Regex, [System.Text.RegularExpressions.RegexOptions]::None, $regexTimeout)
                    $null = $matchesFound.Count  # forces evaluation inside the try so a timeout is caught here
                } catch [System.Text.RegularExpressions.RegexMatchTimeoutException] {
                    continue
                }
                foreach ($m in $matchesFound) {
                    $val = $m.Value
                    if (-not $seen.Add("$($r.RuleId)|$($piece[0] + $m.Index)|$val")) { continue }
                    if ($val -like "*REDACTED*" -or $val -like "*MASKED*" -or $val -like "*YOUR_*") { continue }
                    if ($r.RuleId -eq "OPENAI_KEY" -and $val -like "sk-ant-*") { continue }
                    $relDisplay = $f.FullName
                    $rootPrefix = $scanRoot.TrimEnd('\', '/') + [System.IO.Path]::DirectorySeparatorChar
                    if ($relDisplay.StartsWith($rootPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
                        $relDisplay = ".\" + $relDisplay.Substring($rootPrefix.Length)
                    }
                    $relDisplay = Mask-UserPathString $relDisplay
                    $findings.Add([PSCustomObject]@{
                        Category      = $r.Category
                        RuleId        = $r.RuleId
                        FilePath      = $relDisplay
                        LineNumber    = $lineNum
                        MaskedPreview = (Protect-Snippet -MatchedValue $val -Category $r.Category)
                    })
                }
            }
        }
    }
}

$stamp = Get-Date -Format "yyyyMMdd_HHmmss"
$reportCsv = Join-Path $OutputFolder ("secret_path_leak_report_{0}.csv" -f $stamp)
$csvRows = @($findings | ForEach-Object {
    [PSCustomObject]@{ Category = $_.Category; RuleId = $_.RuleId; FilePath = (ConvertTo-SafeCsvText $_.FilePath); LineNumber = $_.LineNumber; MaskedPreview = (ConvertTo-SafeCsvText $_.MaskedPreview) }
})
Export-ToolkitCsv -Rows $csvRows -LiteralPath $reportCsv -Columns @("Category", "RuleId", "FilePath", "LineNumber", "MaskedPreview")

Write-Host ""
$incomplete = ($unreadableCount -gt 0) -or ($unreadableFolders -gt 0) -or ($skippedLarge -gt 0)
Write-Host ("Scanned {0} file(s) | Unreadable files: {1} | Unreadable folders: {2} | Skipped over 5 MB: {3} | Findings: {4}" -f $files.Count, $unreadableCount, $unreadableFolders, $skippedLarge, $findings.Count) -ForegroundColor $(if ($findings.Count -gt 0 -or $incomplete) { "Yellow" } else { "Green" })
if ($longLines -gt 0) { Write-Host "$longLines very long line(s) were scanned in overlapping pieces." -ForegroundColor DarkGray }
if ($incomplete) { Write-Host "Some files or folders were not scanned (see counts above), so a clean result does not cover them." -ForegroundColor Yellow }
if ($findings.Count -gt 0) {
    $findings | Format-Table Category, RuleId, LineNumber, MaskedPreview, FilePath -AutoSize | Out-String | Write-Host
}
Write-Host "CSV Report: $reportCsv" -ForegroundColor Green

if ($FailOnFindings -and $findings.Count -gt 0) {
    Write-Warning "Leaks detected and -FailOnFindings was specified. Exiting with code 1."
    exit 1
}
exit 0
