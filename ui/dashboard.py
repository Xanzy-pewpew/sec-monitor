from __future__ import annotations

from pathlib import Path
import tkinter as tk
from tkinter import messagebox, ttk

from alert_export import DEFAULT_EXPORT_DIR, export_alerts_csv, export_alerts_json
from alert_history import DEFAULT_LOG_PATH, read_alerts
from app_logger import log_app_error, log_test_alert


class SecurityDashboard:
    def __init__(
        self,
        root: tk.Tk,
        log_path: Path | str = DEFAULT_LOG_PATH,
        export_dir: Path | str = DEFAULT_EXPORT_DIR,
    ) -> None:
        self.root = root
        self.log_path = Path(log_path)
        self.export_dir = Path(export_dir)

        self.root.title("sec-monitor — Alert History & Export")
        self.root.geometry("900x480")

        self.status_var = tk.StringVar(value="Redo")
        self.filter_var = tk.StringVar(value="ALL")

        self._build_ui()
        self.refresh_alerts()

    def _build_ui(self) -> None:
        top = ttk.Frame(self.root, padding=10)
        top.pack(fill=tk.X)

        ttk.Button(top, text="Test Alert", command=self.on_test_alert).pack(side=tk.LEFT)
        ttk.Button(top, text="Uppdatera", command=self.refresh_alerts).pack(
            side=tk.LEFT, padx=(6, 0)
        )

        ttk.Label(top, text="Filter:").pack(side=tk.LEFT, padx=(16, 4))
        filter_combo = ttk.Combobox(
            top,
            textvariable=self.filter_var,
            values=["ALL", "ERROR", "WARNING", "INFO", "TEST"],
            state="readonly",
            width=10,
        )
        filter_combo.pack(side=tk.LEFT)
        filter_combo.bind("<<ComboboxSelected>>", lambda _e: self.refresh_alerts())

        ttk.Button(top, text="Exportera CSV", command=self.on_export_csv).pack(
            side=tk.RIGHT
        )
        ttk.Button(top, text="Exportera JSON", command=self.on_export_json).pack(
            side=tk.RIGHT, padx=(0, 6)
        )

        columns = ("timestamp", "level", "test", "message")
        self.tree = ttk.Treeview(self.root, columns=columns, show="headings", height=16)
        self.tree.heading("timestamp", text="Tid")
        self.tree.heading("level", text="Nivå")
        self.tree.heading("test", text="Test")
        self.tree.heading("message", text="Meddelande")

        self.tree.column("timestamp", width=170, stretch=False)
        self.tree.column("level", width=90, stretch=False)
        self.tree.column("test", width=65, stretch=False)
        self.tree.column("message", width=540, stretch=True)

        scrollbar = ttk.Scrollbar(self.root, orient=tk.VERTICAL, command=self.tree.yview)
        self.tree.configure(yscrollcommand=scrollbar.set)

        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(10, 0), pady=(0, 10))
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y, padx=(0, 10), pady=(0, 10))

        status_bar = ttk.Label(self.root, textvariable=self.status_var, padding=(10, 4))
        status_bar.pack(fill=tk.X, side=tk.BOTTOM)

    def _get_filtered_alerts(self):
        selected = self.filter_var.get()
        if selected == "TEST":
            return read_alerts(self.log_path, only_test_alerts=True)
        if selected in {"ERROR", "WARNING", "INFO"}:
            return read_alerts(self.log_path, levels={selected})
        return read_alerts(self.log_path)

    def refresh_alerts(self) -> None:
        try:
            alerts = self._get_filtered_alerts()
        except Exception as exc:
            log_app_error(f"Failed to read alert history: {exc}", log_path=self.log_path)
            self.status_var.set(f"Fel vid läsning: {exc}")
            return

        for item in self.tree.get_children():
            self.tree.delete(item)

        for entry in reversed(alerts):
            self.tree.insert(
                "",
                tk.END,
                values=(
                    entry.timestamp,
                    entry.level,
                    "JA" if entry.is_test_alert else "",
                    entry.message,
                ),
            )

        self.status_var.set(f"Visar {len(alerts)} larm från {self.log_path}")

    def on_test_alert(self) -> None:
        try:
            tag = log_test_alert(
                "Simulated RDP brute force",
                log_path=self.log_path,
            )
            self.refresh_alerts()
            self.status_var.set(f"Loggade testlarm: {tag}")
        except Exception as exc:
            log_app_error(f"Test alert failed: {exc}", log_path=self.log_path)
            messagebox.showerror("Fel", f"Kunde inte logga testlarm:\n{exc}")

    def on_export_csv(self) -> None:
        try:
            alerts = self._get_filtered_alerts()
            out = export_alerts_csv(alerts, self.export_dir / "alerts.csv")
            self.status_var.set(f"CSV exporterad ({len(alerts)} rader) -> {out}")
        except Exception as exc:
            log_app_error(f"CSV export failed: {exc}", log_path=self.log_path)
            messagebox.showerror("Exportfel", f"CSV-export misslyckades:\n{exc}")

    def on_export_json(self) -> None:
        try:
            alerts = self._get_filtered_alerts()
            out = export_alerts_json(alerts, self.export_dir / "alerts.json")
            self.status_var.set(f"JSON exporterad ({len(alerts)} poster) -> {out}")
        except Exception as exc:
            log_app_error(f"JSON export failed: {exc}", log_path=self.log_path)
            messagebox.showerror("Exportfel", f"JSON-export misslyckades:\n{exc}")


def run_dashboard(
    log_path: Path | str = DEFAULT_LOG_PATH,
    export_dir: Path | str = DEFAULT_EXPORT_DIR,
) -> None:
    root = tk.Tk()
    SecurityDashboard(root, log_path=log_path, export_dir=export_dir)
    root.mainloop()