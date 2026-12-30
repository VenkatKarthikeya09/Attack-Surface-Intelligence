"""Drift-driven passive ASM monitor with SQLite history and regression alerts."""
import json
from pathlib import Path
import sqlite3
from typing import Any


def detect_regressions(prev_map: dict[str, dict[str, Any]], curr_list: list[dict[str, Any]]) -> list[dict[str, str]]:
    alerts: list[dict[str, str]] = []
    for c in curr_list:
        dom = c["domain"]
        if dom not in prev_map:
            alerts.append({"domain": dom, "type": "NEW_ASSET", "detail": f"New authorized asset observed: {dom}"})
            continue
        p = prev_map[dom]
        dropped_hdrs = set(p["headers"]) - set(c["headers"])
        if dropped_hdrs:
            alerts.append({"domain": dom, "type": "HEADER_REGRESSION", "detail": f"Dropped security header(s): {sorted(dropped_hdrs)}"})
        if p["tls_days"] > 14 and c["tls_days"] <= 14:
            alerts.append({"domain": dom, "type": "TLS_EXPIRY_THRESHOLD", "detail": f"TLS dropped from {p['tls_days']}d to {c['tls_days']}d"})
        if p["dmarc"] == "reject" and c["dmarc"] != "reject":
            alerts.append({"domain": dom, "type": "DMARC_DOWNGRADE", "detail": f"DMARC changed from reject to {c['dmarc'] or 'missing'}"})
    return alerts


def run_demo(out_dir: Path) -> dict[str, Any]:
    prev = {
        "example.com": {"headers": ["HSTS", "CSP", "XCTO"], "tls_days": 45, "dmarc": "reject"},
        "app.example.com": {"headers": ["HSTS", "CSP"], "tls_days": 20, "dmarc": "reject"},
    }
    curr = [
        {"domain": "example.com", "headers": ["HSTS", "XCTO"], "tls_days": 40, "dmarc": "reject"},  # dropped CSP!
        {"domain": "app.example.com", "headers": ["HSTS", "CSP"], "tls_days": 11, "dmarc": "none"},  # TLS + DMARC regression!
        {"domain": "beta.example.com", "headers": ["HSTS"], "tls_days": 80, "dmarc": "none"},  # new asset!
    ]
    alerts = detect_regressions(prev, curr)
    out_dir.mkdir(parents=True, exist_ok=True)
    db = out_dir / "asm_drift.db"
    if db.exists():
        db.unlink()
    conn = sqlite3.connect(str(db))
    conn.execute("CREATE TABLE drift_events (domain TEXT, type TEXT, detail TEXT)")
    conn.executemany("INSERT INTO drift_events VALUES (?,?,?)", [(a["domain"], a["type"], a["detail"]) for a in alerts])
    conn.commit()
    conn.close()
    res = {"assets_checked": len(curr), "regression_alerts": len(alerts), "alerts": alerts}
    (out_dir / "drift_report.json").write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
    return res


def main() -> None:
    r = run_demo(Path("reports"))
    print(f"Checked {r['assets_checked']} assets -> {r['regression_alerts']} regression alert(s) persisted to SQLite.")


if __name__ == "__main__":
    main()
