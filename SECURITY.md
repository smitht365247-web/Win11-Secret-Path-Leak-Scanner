# Security Policy

## Design Guarantees
- **100% Offline & Zero Telemetry:** All free MIT scanners run locally on stock Windows 10/11 PowerShell 5.1 with no external network calls, no analytics, and no third-party runtimes.
- **Read-Only Audits:** Free diagnostic utilities never modify Windows Registry keys, delete user files, or alter application configs.
- **Masked Secret Reporting:** Config and leak scanners mask detected token patterns in both console and CSV output so reports never re-leak credentials.

## Reporting a Vulnerability
If you discover a security issue, unsafe path handling, or secret-masking edge case, please do **not** open a public issue with sensitive data. Email **smitht365247@gmail.com** with reproduction steps and your Windows PowerShell version (`$PSVersionTable.PSVersion`). We aim to respond within 48 hours.
