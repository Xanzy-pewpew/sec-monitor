from __future__ import annotations

from dataclasses import asdict
import csv
import json
from pathlib import Path
from typing import Iterable

from alert_history import AlertEntry

DEFAULT_EXPORT_DIR = Path("exports")


def export_alerts_csv(
    alerts: Iterable[AlertEntry],
    output_path: Path | str = DEFAULT_EXPORT_DIR / "alerts.csv",
) -> Path:
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    rows = [asdict(alert) for alert in alerts]
    fieldnames = ["timestamp", "level", "is_test_alert", "message", "raw"]

    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow(row)

    return path


def export_alerts_json(
    alerts: Iterable[AlertEntry],
    output_path: Path | str = DEFAULT_EXPORT_DIR / "alerts.json",
) -> Path:
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    payload = [asdict(alert) for alert in alerts]
    path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return path