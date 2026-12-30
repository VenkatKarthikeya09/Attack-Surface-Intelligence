# attack-surface-intelligence

Spreadsheets of subdomains and open ports go stale almost immediately. This repo takes a different approach: keep an authorized baseline, parse structured outputs (like the included `samples/nmap-lab.xml`), and only raise a flag when something actually regresses.

Right now the drift script checks four things I actually care about in practice:
- a new asset showing up that wasn't in the last snapshot
- a security header (like CSP or HSTS) getting dropped after a deploy
- a TLS cert dipping to 14 days or less remaining
- a DMARC policy weakening away from `reject`

## What's in the repo

- `src/surface.py` — parses Nmap XML and diffs open services against `samples/previous.json`.
- `src/drift_monitor.py` — compares snapshots, stores regression events in SQLite using parameterized inserts, and writes `reports/drift_report.json`.
- `config/scope.yml` — exact-match allowlist template (no wildcards).
- `companions/java_policy_gate/ScopePolicyGate.java` — tiny CI gate that fails if someone sneaks a `*` wildcard into the scope config.
- `deploy/linux/` & `deploy/windows/` — systemd unit and PowerShell runner.

## Quick test

Ubuntu / Linux:
```bash
python3 -m src.drift_monitor
python3 -m unittest discover -s tests -v
```

Windows (PowerShell):
```powershell
py -3 -m src.drift_monitor
py -3 -m unittest discover -s tests -v
```

## Safety note

Only offline lab fixtures are included—no live scanning happens when you run these scripts. Keep it that way unless you have written authorization for every target host in `config/scope.yml`.

License: MIT
