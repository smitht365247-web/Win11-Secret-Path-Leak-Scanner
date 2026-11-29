# Windows 11 Secret & Hardcoded Path Leak Scanner (Portable)

> **Prefer a 1-click `.zip` with verified SHA-256 checksums?**
> Download the free portable launcher package (`$0+`) on [Gumroad](https://smitht365.gumroad.com/l/aaymt?utm_source=github&utm_medium=readme&utm_campaign=secret_leak) — includes `.bat` launcher, offline README, and SHA-256 verification.
> Need automated MCP config backups, redacted JSON exports, or all 6 Pro Windows 11 PowerShell toolkits? Use code **`GITHUB20`** at checkout for **20% off** the [Complete 6-in-1 PowerShell Suite](https://smitht365.gumroad.com/l/pkbvs?utm_source=github&utm_medium=readme&utm_campaign=secret_leak) (`$49` -> `$39.20`).

**Free, 100% offline, zero-install Windows 10/11 PowerShell scanner** that catches accidentally leaked API keys, access tokens, and hardcoded `C:\Users\<name>\...` paths before you publish code or share configs - strictly read-only, no Python or Docker required (Windows PowerShell 5.1 compatible).

- **Verified Release ZIP (Gumroad `$0+`):** https://smitht365.gumroad.com/l/aaymt
- **GitHub Releases:** https://github.com/smitht365247-web/Win11-Secret-Path-Leak-Scanner/releases

## Quick Start
1. Download the latest verified ZIP from [GitHub Releases](https://github.com/smitht365247-web/Win11-Secret-Path-Leak-Scanner/releases) or [Gumroad](https://smitht365.gumroad.com/l/aaymt).
2. Right-click the `.zip` -> **Properties** -> check **Unblock** -> **Apply / OK**, then extract.
3. Double-click `RUN_LEAK_SCANNER.bat` (or run `Scan-SecretAndPathLeaks.ps1 -FailOnFindings` as a pre-release CI gate). Matched secrets are masked (`sk-pro...[MASKED]`) so reports never re-leak keys.

## Free Scanner vs. Paid Pro Toolkit
| Capability | Secret & Path Leak Scanner (`$0+` Free) | [MCP Config & Backup Manager (`$19`)](https://smitht365.gumroad.com/l/azwibq) | [3-in-1 Local AI Suite (`$29`, Save `$28`)](https://smitht365.gumroad.com/l/pfsgkz) |
| :--- | :---: | :---: | :---: |
| Scan `.ps1`, `.py`, `.json`, `.md`, `.env`, `.bat` for keys & paths | Yes | - | - |
| Safe masked console + UTF-8 CSV report (`-FailOnFindings`) | Yes | - | - |
| Automated secret-redacted MCP JSON config exports | - | Yes | Yes |
| SHA-256 snapshot backups, validation & 1-click rollback | - | Yes | Yes |
| Plus Ollama Command Center + Local Whisper Studio | - | - | Yes |

## Windows SmartScreen Unblock Note
Because `.bat` and `.ps1` scripts downloaded from the internet are unsigned, Windows SmartScreen may show *"Windows protected your PC"* on first run:
- **Option A:** Click **More info** -> **Run anyway**.
- **Option B:** Right-click the `.zip` before extracting -> **Properties** -> check **Unblock** -> **Apply / OK** -> extract.
## More Free Windows 11 PowerShell Tools (100% Offline, Zero-Install)
- **Ollama Hardware & Model Fit Checker** - [GitHub](https://github.com/smitht365247-web/windows11-ollama-hardware-fit-checker) | [Gumroad ($0+)](https://smitht365.gumroad.com/l/rkhkom)
- **Local AI Storage Auditor** - [GitHub](https://github.com/smitht365247-web/Win11-Local-AI-Storage-Auditor) | [Gumroad ($0+)](https://smitht365.gumroad.com/l/zhagpn)
- **MCP Config Health Scanner** - [GitHub](https://github.com/smitht365247-web/windows11-mcp-agent-config-scanner) | [Gumroad ($0+)](https://smitht365.gumroad.com/l/ofxozx)
- **Secret & Hardcoded Path Leak Scanner** - [GitHub](https://github.com/smitht365247-web/Win11-Secret-Path-Leak-Scanner) | [Gumroad ($0+)](https://smitht365.gumroad.com/l/aaymt)
- **Local Whisper Preflight Checker** - [GitHub](https://github.com/smitht365247-web/windows11-whisper-preflight-checker) | [Gumroad ($0+)](https://smitht365.gumroad.com/l/inttob)
- **Single-Folder SHA-256 Hash Checker** - [GitHub](https://github.com/smitht365247-web/windows11-sha256-hash-checker) | [Gumroad ($0+)](https://smitht365.gumroad.com/l/olkmxs)
- **Bloat, Telemetry & Privacy Scanner** - [GitHub](https://github.com/smitht365247-web/windows11-bloat-privacy-scanner) | [Gumroad ($0+)](https://smitht365.gumroad.com/l/fydryu)

Browse all 15 portable Windows 10/11 toolkits & bundles: https://smitht365.gumroad.com
