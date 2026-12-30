from app_logger import log_app_error, log_test_alert


def test_log_app_error_writes_file(tmp_path):
    log_file = tmp_path / "sec-monitor.log"
    log_app_error("Scanner crashed on socket", log_path=log_file)

    text = log_file.read_text(encoding="utf-8")
    assert "[ERROR] Scanner crashed on socket" in text


def test_log_test_alert_writes_warning_and_returns_tag(tmp_path):
    log_file = tmp_path / "sec-monitor.log"
    msg = log_test_alert("Simulated RDP brute force", log_path=log_file)

    assert "[TEST ALERT][DANGER]" in msg
    text = log_file.read_text(encoding="utf-8")
    assert "[WARNING] [TEST ALERT][DANGER] Simulated RDP brute force" in text
