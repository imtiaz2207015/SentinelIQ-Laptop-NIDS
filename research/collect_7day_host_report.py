"""
7-Day Real-World Host Telemetry Report Collector for SentinelIQ IEEE Paper.

Queries the local SentinelIQ PostgreSQL database (`alerts_db` inside Docker
container `nids-platform-db-1`) over a configurable observation window (default:
7 days) and produces:
  1. `research/results/host_7day_report.json` (structured telemetry metrics)
  2. A ready-to-paste IEEE LaTeX snippet reporting packets inspected, alerts/day,
     false-alarm breakdown, firewall blocks, and self-lockout verification.

Usage:
  python research/collect_7day_host_report.py --days 7
  python research/collect_7day_host_report.py --since 2026-12-13
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List

REPO_ROOT = Path(__file__).resolve().parent.parent
OUT_PATH = REPO_ROOT / "research" / "results" / "host_7day_report.json"


def run_psql_json(container: str, user: str, dbname: str, sql: str) -> List[Dict[str, Any]]:
    wrapped = f"SELECT COALESCE(json_agg(t), '[]'::json) FROM ({sql}) t;"
    cmd = [
        "docker", "exec", container,
        "psql", "-U", user, "-d", dbname, "-t", "-A", "-c", wrapped,
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout).strip()
        raise RuntimeError(
            f"Could not query PostgreSQL container '{container}'. "
            f"Ensure Docker Desktop and SentinelIQ stack are running.\nDetails: {err}"
        )
    raw = (proc.stdout or "[]").strip()
    return json.loads(raw) if raw else []


def collect_report(container: str, user: str, dbname: str, days: float, since_iso: str | None) -> Dict[str, Any]:
    now_utc = datetime.now(timezone.utc)
    if since_iso:
        start_dt = datetime.fromisoformat(since_iso.replace("Z", "+00:00"))
        if start_dt.tzinfo is None:
            start_dt = start_dt.replace(tzinfo=timezone.utc)
        days = max((now_utc - start_dt).total_seconds() / 86400.0, 1e-3)
    else:
        start_dt = now_utc - timedelta(days=days)

    start_epoch = start_dt.timestamp()
    start_str = start_dt.strftime("%Y-%m-%d %H:%M:%S")

    sensors = run_psql_json(
        container, user, dbname,
        "SELECT host, packets, uptime, last_seen, sensor_ip, gateway_ip FROM sensor_status",
    )
    alerts_by_type = run_psql_json(
        container, user, dbname,
        f"""
        SELECT type, COUNT(*)::int AS count,
               SUM(CASE WHEN status = 'false_positive' THEN 1 ELSE 0 END)::int AS marked_fp
        FROM alerts
        WHERE (ingested_at IS NOT NULL AND ingested_at >= {start_epoch})
           OR (ingested_at IS NULL AND time >= '{start_str}')
        GROUP BY type
        ORDER BY count DESC
        """,
    )
    blocks = run_psql_json(
        container, user, dbname,
        f"""
        SELECT ip, status, source, created_at
        FROM blocked_ips
        WHERE created_at >= '{start_dt.strftime('%Y-%m-%dT%H:%M:%SZ')}'
           OR created_at >= '{start_str}'
        """,
    )

    total_packets = sum(int(s.get("packets") or 0) for s in sensors)
    max_uptime_sec = max((int(s.get("uptime") or 0) for s in sensors), default=0)
    protected_ips = {"127.0.0.1", "0.0.0.0"}
    for s in sensors:
        if s.get("sensor_ip"):
            protected_ips.add(str(s["sensor_ip"]).strip())
        if s.get("gateway_ip"):
            protected_ips.add(str(s["gateway_ip"]).strip())

    total_alerts = sum(int(r["count"]) for r in alerts_by_type)
    total_marked_fp = sum(int(r.get("marked_fp") or 0) for r in alerts_by_type)
    auto_blocks = sum(1 for b in blocks if str(b.get("source") or "").lower() == "auto")
    manual_blocks = len(blocks) - auto_blocks
    self_lockouts = sum(1 for b in blocks if str(b.get("ip") or "").strip() in protected_ips)

    alerts_per_day = round(total_alerts / max(days, 1e-3), 2)
    fp_per_day = round(total_marked_fp / max(days, 1e-3), 2)
    alerts_per_million_pkts = (
        round((total_alerts / total_packets) * 1_000_000.0, 2) if total_packets > 0 else 0.0
    )

    report = {
        "generated_at_utc": now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "window": {
            "start_utc": start_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "end_utc": now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "days": round(days, 2),
        },
        "sensor_summary": {
            "hosts": [s.get("host") for s in sensors if s.get("host")],
            "total_packets_inspected": total_packets,
            "max_continuous_uptime_hours": round(max_uptime_sec / 3600.0, 2),
            "protected_ips_checked": sorted(protected_ips),
        },
        "alerts_summary": {
            "total_alerts": total_alerts,
            "alerts_per_day": alerts_per_day,
            "alerts_per_million_packets": alerts_per_million_pkts,
            "marked_false_positives": total_marked_fp,
            "marked_fp_per_day": fp_per_day,
            "by_type": alerts_by_type,
        },
        "enforcement_summary": {
            "total_blocks": len(blocks),
            "auto_blocks": auto_blocks,
            "manual_blocks": manual_blocks,
            "self_lockouts": self_lockouts,
        },
    }
    return report


def format_latex_snippet(report: Dict[str, Any]) -> str:
    w = report["window"]
    s = report["sensor_summary"]
    a = report["alerts_summary"]
    e = report["enforcement_summary"]
    return (
        "% --- Paste into Section V-D of sentineliq_ieee.tex ---\n"
        f"Over a continuous {w['days']:.1f}-day Windows~11 host deployment "
        f"({s['total_packets_inspected']:,} packets inspected), SentinelIQ "
        f"generated {a['total_alerts']} total alerts ({a['alerts_per_day']:.2f} alerts/day, "
        f"{a['alerts_per_million_packets']:.2f} per $10^6$ packets), enforced "
        f"{e['total_blocks']} firewall blocks ({e['auto_blocks']} automated, "
        f"{e['manual_blocks']} manual), and recorded \\textbf{{{e['self_lockouts']}}} self-lockouts.\n"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Collect 7-day real-world SentinelIQ host metrics.")
    parser.add_argument("--days", type=float, default=7.0, help="Observation window in days (default: 7)")
    parser.add_argument("--since", type=str, default=None, help="ISO start date/time (e.g. 2026-12-13)")
    parser.add_argument("--container", type=str, default="nids-platform-db-1", help="Postgres Docker container")
    parser.add_argument("--user", type=str, default="nids", help="Postgres username")
    parser.add_argument("--db", type=str, default="alerts_db", help="Postgres database name")
    args = parser.parse_args()

    try:
        report = collect_report(args.container, args.user, args.db, args.days, args.since)
    except RuntimeError as exc:
        print(f"[warn] {exc}", file=sys.stderr)
        sys.exit(2)

    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"[ok] Saved 7-day telemetry report to {OUT_PATH}\n")
    print(json.dumps(report, indent=2))
    print("\n" + format_latex_snippet(report))


if __name__ == "__main__":
    main()
