"""Retention maintenance: delete data older than the retention window.

Works on whatever AEGIS_DATABASE_URL points at (SQLite or PostgreSQL). Intended to be run
periodically (cron / Task Scheduler / a sidecar).

Usage:
    python scripts/prune.py --days 30                 # closed/resolved alerts older than 30d
    python scripts/prune.py --days 30 --include-events # also prune raw events (see hash-chain note)

Defaults to AEGIS_RETENTION_DAYS when --days is omitted. The same as
`python -m app.maintenance prune` in server/, which is also available inside the container.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "server"))

from app import maintenance  # noqa: E402  (after sys.path setup)

if __name__ == "__main__":
    sys.exit(maintenance.main(["prune", *sys.argv[1:]]))
