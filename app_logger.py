import logging
from pathlib import Path

LOG_DIR = Path("logs")
LOG_FILE = LOG_DIR / "sec-monitor.log"


def get_app_logger(log_path: Path = LOG_FILE) -> logging.Logger:
    """Returns a file logger for application errors and test alerts."""
    log_path.parent.mkdir(parents=True, exist_ok=True)
    logger_name = f"sec_monitor.{log_path.resolve()}"
    logger = logging.getLogger(logger_name)
    logger.setLevel(logging.INFO)
    logger.propagate = False

    resolved = str(log_path.resolve())
    has_file_handler = any(
        isinstance(h, logging.FileHandler) and getattr(h, "baseFilename", None) == resolved
        for h in logger.handlers
    )
    if not has_file_handler:
        handler = logging.FileHandler(log_path, encoding="utf-8")
        formatter = logging.Formatter(
            "%(asctime)s [%(levelname)s] %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )
        handler.setFormatter(formatter)
        logger.addHandler(handler)

    return logger


def log_app_error(message: str, log_path: Path = LOG_FILE) -> None:
    get_app_logger(log_path).error(message)


def log_test_alert(message: str = "Simulated DANGER alert triggered from UI", log_path: Path = LOG_FILE) -> str:
    formatted = f"[TEST ALERT][DANGER] {message}"
    get_app_logger(log_path).warning(formatted)
    return formatted