import csv
import json

from alert_export import export_alerts_csv, export_alerts_json
from alert_history import parse_alert_line, read_alerts


def test_read_alerts_missing_file_returns_empty(tmp_path):
    assert read_alerts(tmp_path / "missing.log") == []


def test_parse_alert_line_detects_test_alert_and_level():
    line = "2026-12-30 15:00:00 [WARNING] [TEST ALERT][DANGER] Simulated RDP brute force"
    entry = parse_alert_line(line)

    assert entry is not None
    assert entry.timestamp == "2026-12-30 15:00:00"
    assert entry.level == "WARNING"
    assert entry.is_test_alert is True
    assert "[TEST ALERT][DANGER]" in entry.message


def test_read_alerts_filters_by_level_and_test_flag(tmp_path):
    log_file = tmp_path / "sec-monitor.log"
    log_file.write_text(
        "\n".join(
            [
                "2026-12-30 14:00:00 [ERROR] Scanner crashed on socket",
                "2026-12-30 14:01:00 [WARNING] [TEST ALERT][DANGER] Simulated RDP brute force",
                "2026-12-30 14:02:00 [INFO] Heartbeat ok",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    errors = read_alerts(log_file, levels={"ERROR"})
    assert len(errors) == 1
    assert errors[0].level == "ERROR"

    test_alerts = read_alerts(log_file, only_test_alerts=True)
    assert len(test_alerts) == 1
    assert test_alerts[0].is_test_alert is True


def test_export_alerts_csv_and_json(tmp_path):
    log_file = tmp_path / "sec-monitor.log"
    log_file.write_text(
        "2026-12-30 14:01:00 [WARNING] [TEST ALERT][DANGER] Simulated RDP brute force\n",
        encoding="utf-8",
    )
    alerts = read_alerts(log_file)

    csv_path = export_alerts_csv(alerts, tmp_path / "exports" / "alerts.csv")
    json_path = export_alerts_json(alerts, tmp_path / "exports" / "alerts.json")

    assert csv_path.exists()
    with csv_path.open(encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows) == 1
    assert rows[0]["level"] == "WARNING"
    assert rows[0]["is_test_alert"] == "True"

    assert json_path.exists()
    data = json.loads(json_path.read_text(encoding="utf-8"))
    assert len(data) == 1
    assert data[0]["message"] == "[TEST ALERT][DANGER] Simulated RDP brute force"