from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re

DEFAULT_LOG_PATH = Path("logs/sec-monitor.log")

_LINE_RE = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:,\d+)?|\S+)?\s*"
    r"\[(?P<level>[A-Z]+)\]\s*(?P<message>.*)$"
)


@dataclass(frozen=True)
class AlertEntry:
    level: str
    message: str
    timestamp: str = ""
    is_test_alert: bool = False
    raw: str = ""


def parse_alert_line(line: str) -> AlertEntry | None:
    cleaned = line.strip()
    if not cleaned:
        return None

    match = _LINE_RE.match(cleaned)
    if match:
        level = match.group("level")
        message = match.group("message").strip()
        timestamp = (match.group("timestamp") or "").strip()
    else:
        level = "INFO"
        message = cleaned
        timestamp = ""

    is_test_alert = "[TEST ALERT]" in message or "[TEST ALERT][DANGER]" in message
    return AlertEntry(
        level=level,
        message=message,
        timestamp=timestamp,
        is_test_alert=is_test_alert,
        raw=cleaned,
    )


def read_alerts(
    log_path: Path | str = DEFAULT_LOG_PATH,
    *,
    levels: set[str] | None = None,
    only_test_alerts: bool = False,
) -> list[AlertEntry]:
    path = Path(log_path)
    if not path.exists():
        return []

    entries: list[AlertEntry] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        entry = parse_alert_line(line)
        if entry is None:
            continue
        if levels is not None and entry.level not in levels:
            continue
        if only_test_alerts and not entry.is_test_alert:
            continue
        entries.append(entry)

    return entries