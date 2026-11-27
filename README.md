# Windows 11 Secret & Hardcoded Path Leak Scanner (v1.2)

Strictly read-only Windows 10/11 PowerShell scanner that checks repos and folders before publishing for accidentally leaked API keys/tokens and hardcoded `C:\Users\<name>\...` paths (Windows PowerShell 5.1 compatible).

## Scanned File Types
`.ps1`, `.py`, `.json`, `.md`, `.env`, `.bat`

## Detected Patterns
- OpenAI (`sk-...`, `sk-proj-...`)
- Anthropic (`sk-ant-...`)
- GitHub (`ghp_...`, `gho_...`, `github_pat_...`)
- Google API keys (`AIza...`)
- Generic `api_key=` / `token=` / `secret_key=` assignments
- Hardcoded Windows user paths (`C:\Users\<name>\...`)

## Features
- Masks secret values in console and CSV output so reports never re-leak full keys.
- Exports Excel-ready UTF-8 (BOM) CSV (`secret_path_leak_report_*.csv`).
- Supports `-FailOnFindings` (exits `1` when leaks are detected, ideal for pre-release gates).
- Safe for spaces, `[brackets]`, bare drive roots, and UTF-8/CJK filenames (`-LiteralPath`).

## Quick Start
1. Unzip the archive.
2. Double-click `RUN_LEAK_SCANNER.bat` and paste or drag-and-drop a folder to scan.

## Windows SmartScreen Unblock Instructions
Because `.bat` and `.ps1` files downloaded from the internet are unsigned, Windows SmartScreen may show "Windows protected your PC" on first run:
- **Option A:** Click **More info** -> **Run anyway**.
- **Option B:** Right-click the `.zip` before extracting -> **Properties** -> check **Unblock** -> **Apply / OK** -> extract.

## Gumroad Listing
- https://smitht365.gumroad.com/l/aaymt
