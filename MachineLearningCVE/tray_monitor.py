#!/usr/bin/env python3
"""
SentinelIQ Windows System Tray Monitor & Desktop Toast Notifications.

Runs silently in the user's desktop session (pythonw.exe) alongside the 24/7
SYSTEM protection service:
  - Draws a live Shield icon in the Windows system tray (teal = protected, red = alert/offline)
  - Tails alerts.csv and polls blocked-ips to fire native Windows toast notifications
    whenever a threat is detected or an attacker IP is blocked
  - Provides 1-click menu shortcuts to open the Dashboard, Alerts, and Blocked IPs
"""

import csv
import json
import os
import sys
import threading
import time
import urllib.request
import webbrowser

from PIL import Image, ImageDraw
import pystray

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ENV_FILE = os.path.join(SCRIPT_DIR, ".laptop_sensor.env")
ALERTS_CSV = os.path.join(SCRIPT_DIR, "alerts.csv")


def load_config():
    cfg = {
        "SERVER_URL": os.environ.get("SERVER_URL", "http://127.0.0.1:8088").strip().rstrip("/"),
        "SENSOR_KEY": os.environ.get("SENSOR_KEY", "").strip(),
    }
    if os.path.exists(ENV_FILE):
        try:
            with open(ENV_FILE, "r", encoding="utf-8-sig") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#") or "=" not in line:
                        continue
                    k, v = line.split("=", 1)
                    k, v = k.strip(), v.strip()
                    if k in cfg and v:
                        cfg[k] = v.rstrip("/") if k == "SERVER_URL" else v
        except Exception:
            pass
    return cfg


def create_shield_icon(state="online"):
    """Draw a crisp 64x64 shield icon for the Windows taskbar tray."""
    size = 64
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    colors = {
        "online": ("#14b8a6", "#0f766e", "#ffffff"),   # SentinelIQ teal
        "alert": ("#ef4444", "#b91c1c", "#ffffff"),    # Red alert flash
        "offline": ("#64748b", "#334155", "#e2e8f0"),  # Slate gray
    }
    fill, outline, accent = colors.get(state, colors["online"])

    # Shield polygon
    shield = [
        (32, 4),
        (56, 14),
        (54, 34),
        (45, 50),
        (32, 60),
        (19, 50),
        (10, 34),
        (8, 14),
    ]
    draw.polygon(shield, fill=fill, outline=outline)

    if state == "alert":
        # Exclamation mark
        draw.rectangle([29, 18, 35, 38], fill=accent)
        draw.ellipse([28, 42, 36, 50], fill=accent)
    elif state == "offline":
        # Minus bar
        draw.rectangle([20, 29, 44, 35], fill=accent)
    else:
        # Checkmark
        draw.line([(21, 33), (29, 41), (44, 23)], fill=accent, width=5)

    return img


class SentinelTrayApp:
    def __init__(self):
        self.cfg = load_config()
        self.server_url = self.cfg["SERVER_URL"] or "http://127.0.0.1:8088"
        self.sensor_key = self.cfg["SENSOR_KEY"]
        self.stop_event = threading.Event()
        self.online = False
        self.active_blocks = set()
        self.last_alert_ts = 0.0
        self.icon = None
        self._csv_offset = 0
        if os.path.exists(ALERTS_CSV):
            try:
                self._csv_offset = os.path.getsize(ALERTS_CSV)
            except OSError:
                self._csv_offset = 0

    def _status_label(self, _item=None):
        if not self.online:
            return "Status: Connecting..."
        n = len(self.active_blocks)
        suffix = f" ({n} IP blocked)" if n == 1 else (f" ({n} IPs blocked)" if n > 1 else "")
        return f"Status: Protected{suffix}"

    def _open_url(self, path=""):
        url = f"{self.server_url}{path}"
        webbrowser.open(url)

    def _poll_platform(self):
        if not self.sensor_key:
            self.cfg = load_config()
            self.sensor_key = self.cfg["SENSOR_KEY"]
            if not self.sensor_key:
                self.online = False
                return
        req = urllib.request.Request(
            f"{self.server_url}/api/alerts/sensor/blocked-ips",
            headers={"Accept": "application/json", "X-Sensor-Key": self.sensor_key},
            method="GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=4) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            self.online = True
            ips = set()
            for item in data.get("ips") or []:
                if isinstance(item, str):
                    ips.add(item)
                elif isinstance(item, dict) and item.get("ip"):
                    ips.add(str(item["ip"]))
            newly_blocked = ips - self.active_blocks
            if self.active_blocks or newly_blocked:
                for ip in sorted(newly_blocked):
                    self._notify(
                        "SentinelIQ Firewall Blocked IP",
                        f"Blocked {ip} in Windows Defender Firewall.",
                    )
            self.active_blocks = ips
        except Exception:
            self.online = False

    def _poll_alerts_csv(self):
        if not os.path.exists(ALERTS_CSV):
            return
        try:
            size = os.path.getsize(ALERTS_CSV)
            if size < self._csv_offset:
                self._csv_offset = 0
            if size == self._csv_offset:
                return
            with open(ALERTS_CSV, "r", encoding="utf-8", errors="replace") as f:
                f.seek(self._csv_offset)
                chunk = f.read()
                self._csv_offset = f.tell()
            for row in csv.reader(chunk.splitlines()):
                if len(row) < 5 or row[0] == "time":
                    continue
                _ts, atype, src, _dst, dport = row[:5]
                detail = row[5] if len(row) > 5 else ""
                self.last_alert_ts = time.time()
                port_part = f" (port {dport})" if dport and str(dport) != "0" else ""
                msg = f"{atype} from {src}{port_part}"
                if detail:
                    msg = f"{msg} — {detail[:80]}"
                self._notify("SentinelIQ Threat Detected", msg)
        except Exception:
            pass

    def _notify(self, title, message):
        if self.icon is None:
            return
        try:
            self.icon.notify(message, title)
        except Exception:
            pass

    def _refresh_icon(self):
        if self.icon is None:
            return
        if time.time() - self.last_alert_ts < 20:
            state = "alert"
        elif self.online:
            state = "online"
        else:
            state = "offline"
        try:
            self.icon.icon = create_shield_icon(state)
            self.icon.title = f"SentinelIQ — {self._status_label()}"
            self.icon.update_menu()
        except Exception:
            pass

    def _monitor_loop(self):
        # Initial platform sync
        self._poll_platform()
        self._refresh_icon()
        while not self.stop_event.wait(4.0):
            self._poll_alerts_csv()
            self._poll_platform()
            self._refresh_icon()

    def _on_quit(self, icon, _item):
        self.stop_event.set()
        icon.stop()

    def run(self):
        menu = pystray.Menu(
            pystray.MenuItem(self._status_label, None, enabled=False),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Open Dashboard", lambda _i, _m: self._open_url("/")),
            pystray.MenuItem("View Alerts", lambda _i, _m: self._open_url("/alerts")),
            pystray.MenuItem("Blocked IPs", lambda _i, _m: self._open_url("/blocked")),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Quit Tray Icon", self._on_quit),
        )
        self.icon = pystray.Icon(
            "SentinelIQ",
            create_shield_icon("online"),
            "SentinelIQ Laptop Protection",
            menu,
        )
        threading.Thread(target=self._monitor_loop, daemon=True).start()
        self.icon.run()


if __name__ == "__main__":
    SentinelTrayApp().run()
