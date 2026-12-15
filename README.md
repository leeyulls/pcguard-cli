# pcguard-cli

Zero-dependency, 100% offline Python CLI for **Folder SHA-256 Integrity Baselines** and **Read-Only Junk/Large-File Auditing**.

## Quick Start

```bash
# 1. Create a SHA-256 integrity baseline for any folder
python pcguard.py baseline ./my_folder -o baseline.json

# 2. Verify later to detect modified, added, or missing files
python pcguard.py verify ./my_folder -b baseline.json

# 3. Read-only scan for .tmp / .log / .bak and large files
python pcguard.py junk-scan ./my_folder --min-mb 50
```

## Need the Full 5-in-1 Windows Desktop GUI?

**PCGuard Studio ($6 · Windows .exe · EN/KR)** bundles 5 offline privacy & PC hygiene tools in a single portable desktop app (no Python, no internet, no telemetry):
1. **Temp & Junk Disk Auditor** (Dry-run preview + selective safe cleanup)
2. **Startup & Persistence Inspector** (Read-only Registry Run & Startup folder audit)
3. **Hosts & Listening Ports Guard** (Local hosts check + active listening port-to-process map)
4. **Folder Integrity Baseline** (SHA-256 tamper watcher)
5. **Privacy Trace Sweeper** (Clipboard, Recent Items, PowerShell history purge)

- Gumroad: https://jjht77user.gumroad.com/l/ikdida
- Itch.io: https://leeyullsstudio.itch.io/pcguard-studio
