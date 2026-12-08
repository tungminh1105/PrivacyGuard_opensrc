"""Native Windows Desktop GUI for PrivacyGuard (Light Mode + 3-Thread Realtime Sensors + Treeview).

Architecture:
- 3 independent background daemon threads so fast sensors never block:
  1. fast_sensor_loop (0.4s): Clipboard + Downloads watcher (zero network I/O).
  2. browser_sensor_loop (1.2s): Browser History + Window Title + AI model.
  3. sysmon_loop (2.0s): LiveSysmonCollector + RealtimeGuardService.
- Clean Light Mode layout with zero fixed-height cards, dynamic wraplength on
  Canvas resize, 5-column grid sensor strip, max 6 cards on Live view, and
  ttk.Treeview table on Logs view for instant scrolling without frame overlap.
"""

from __future__ import annotations

import ctypes
import json
import logging
import os
import socket
import sys
import threading
import time
import tkinter as tk
from tkinter import messagebox, scrolledtext, ttk
from typing import Any, Callable, Dict, List, Optional

if sys.platform == "win32":
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass

from PIL import Image, ImageDraw
import pystray
from pystray import Menu, MenuItem

from core.dl_phishing_model import extract_host
from core.guard_service import RealtimeGuardService
from core.paths import (
    get_default_config_path,
    get_default_db_path,
    resolve_path,
)
from core.realtime_sensors import RealtimeSensorManager
from ui.helpers import (
    load_realtime_alerts,
    mark_alerts_reviewed,
    normalize_alert_for_ui,
)

logger = logging.getLogger("privacyguard.desktop")

SINGLE_INSTANCE_PORT = 47821

# Light Mode Palette
BG_SIDEBAR = "#FFFFFF"
BG_MAIN = "#F8FAFC"
BG_CARD = "#FFFFFF"
BG_CARD_INNER = "#F1F5F9"
BG_STATUS_BAR = "#F1F5F9"
BORDER_SUBTLE = "#E2E8F0"
TEXT_PRIMARY = "#0F172A"
TEXT_SECONDARY = "#475569"
ACCENT_BLUE = "#2563EB"
ACCENT_BLUE_HOVER = "#1D4ED8"

BANNER_SAFE_BG = "#ECFDF5"
BANNER_SAFE_BORDER = "#10B981"
BANNER_SAFE_FG = "#065F46"

BANNER_WARN_BG = "#FFFBEB"
BANNER_WARN_BORDER = "#F59E0B"
BANNER_WARN_FG = "#92400E"

BANNER_DANGER_BG = "#FEF2F2"
BANNER_DANGER_BORDER = "#EF4444"
BANNER_DANGER_FG = "#991B1B"


def is_admin() -> bool:
    """Return True if the current process has Windows Administrator privileges."""
    if sys.platform != "win32":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def get_asset_path(filename: str) -> Optional[str]:
    """Locate an asset file across PyInstaller _MEIPASS, exe dir, and PROJECT_ROOT."""
    candidates = []
    if hasattr(sys, "_MEIPASS"):
        candidates.append(os.path.join(sys._MEIPASS, "assets", filename))
        candidates.append(os.path.join(sys._MEIPASS, filename))
    if getattr(sys, "executable", None):
        exe_dir = os.path.dirname(os.path.abspath(sys.executable))
        candidates.append(os.path.join(exe_dir, "assets", filename))
        candidates.append(os.path.join(exe_dir, filename))
    candidates.append(resolve_path(os.path.join("assets", filename)))
    for path in candidates:
        if path and os.path.exists(path):
            return path
    return None


def create_shield_icon(size: int = 64, color: tuple = (16, 185, 129)) -> Image.Image:
    """Generate a fallback shield icon image for the System Tray."""
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    s = size / 64.0
    pts = [
        (int(32 * s), int(4 * s)),
        (int(58 * s), int(14 * s)),
        (int(58 * s), int(38 * s)),
        (int(32 * s), int(60 * s)),
        (int(6 * s), int(38 * s)),
        (int(6 * s), int(14 * s)),
    ]
    draw.polygon(pts, fill=(color[0], color[1], color[2], 255))
    return img


def try_signal_existing_instance(port: int = SINGLE_INSTANCE_PORT) -> bool:
    """If an instance is already listening on port, ask it to show and return True."""
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.4) as sock:
            sock.sendall(b"SHOW\n")
        return True
    except OSError:
        return False


def compute_banner_state(alerts: List[Dict[str, Any]]) -> Dict[str, str]:
    """Compute top status banner text and Light Mode colors from active alerts."""
    active = [a for a in alerts if a.get("status", "new") == "new"]
    high_or_crit = [
        a for a in active if a.get("severity") in {"Cao", "Nghiêm trọng"}
    ]
    med = [a for a in active if a.get("severity") == "Trung bình"]

    if high_or_crit:
        return {
            "level": "danger",
            "bg": BANNER_DANGER_BG,
            "border": BANNER_DANGER_BORDER,
            "fg": BANNER_DANGER_FG,
            "title": "CẢNH BÁO NGUY CƠ LỪA ĐẢO / RÒ RỈ CAO",
            "subtitle": (
                f"Phát hiện {len(high_or_crit)} cảnh báo mức độ Cao / Nghiêm trọng chưa xử lý. "
                "Vui lòng đọc kỹ khuyến nghị bên dưới, không mở tệp lạ và không đọc mã OTP."
            ),
        }
    if med:
        return {
            "level": "warn",
            "bg": BANNER_WARN_BG,
            "border": BANNER_WARN_BORDER,
            "fg": BANNER_WARN_FG,
            "title": "CẦN CHÚ Ý — PHÁT HIỆN DẤU HIỆU BẤT THƯỜNG",
            "subtitle": (
                f"Có {len(med)} cảnh báo mức Trung bình cần bạn kiểm tra lại bên dưới."
            ),
        }
    return {
        "level": "safe",
        "bg": BANNER_SAFE_BG,
        "border": BANNER_SAFE_BORDER,
        "fg": BANNER_SAFE_FG,
        "title": "MÁY TÍNH ĐANG ĐƯỢC BẢO VỆ AN TOÀN",
        "subtitle": (
            "Khiên bảo vệ thời gian thực & AI chống lừa đảo đang hoạt động. Chưa ghi nhận nguy cơ mới nào."
        ),
    }


class FloatingAlertPopup:
    """Custom Light Mode floating corner notification window."""

    def __init__(
        self,
        root: tk.Tk,
        alert: Dict[str, Any],
        on_view_details: Optional[Callable[[], None]] = None,
        auto_close_ms: int = 10000,
    ):
        self.root = root
        self.win = tk.Toplevel(root)
        self.win.overrideredirect(True)
        self.win.attributes("-topmost", True)

        is_scam = alert.get("category") == "ANTI_SCAM"
        border_col = "#EF4444" if is_scam else "#F59E0B"
        pill_bg = "#DC2626" if is_scam else "#D97706"
        pill_text = "CHỐNG LỪA ĐẢO" if is_scam else "RÒ RỈ DỮ LIỆU"

        self.win.configure(bg=border_col)

        width = 400
        height = 170
        try:
            sw = self.win.winfo_screenwidth()
            sh = self.win.winfo_screenheight()
            x = max(10, sw - 420)
            y = max(10, sh - 220)
            self.win.geometry(f"{width}x{height}+{x}+{y}")
        except Exception:
            self.win.geometry(f"{width}x{height}")

        inner = tk.Frame(self.win, bg="#FFFFFF", padx=14, pady=10)
        inner.pack(fill="both", expand=True, padx=2, pady=2)

        top = tk.Frame(inner, bg="#FFFFFF")
        top.pack(fill="x")
        tk.Label(
            top,
            text=f"🛡️ {pill_text}",
            bg=pill_bg,
            fg="#FFFFFF",
            font=("Segoe UI", 8, "bold"),
            padx=7,
            pady=2,
        ).pack(side="left")

        sev = str(alert.get("severity") or "Cao")
        score_100 = int(round(float(alert.get("score_100") or 0.0)))
        tk.Label(
            top,
            text=f"{sev} {score_100}/100",
            bg="#FEF2F2" if is_scam else "#FFFBEB",
            fg="#991B1B" if is_scam else "#92400E",
            font=("Segoe UI", 8, "bold"),
            padx=6,
            pady=2,
        ).pack(side="right")

        title_txt = str(alert.get("user_title") or "Cảnh báo bảo mật ANSV")
        summary_txt = str(alert.get("user_summary") or "")
        if len(summary_txt) > 110:
            summary_txt = summary_txt[:107] + "..."

        tk.Label(
            inner,
            text=title_txt,
            bg="#FFFFFF",
            fg=TEXT_PRIMARY,
            font=("Segoe UI", 10, "bold"),
            anchor="w",
            wraplength=366,
            justify="left",
        ).pack(fill="x", pady=(6, 2))

        tk.Label(
            inner,
            text=summary_txt,
            bg="#FFFFFF",
            fg=TEXT_SECONDARY,
            font=("Segoe UI", 8),
            anchor="w",
            wraplength=366,
            justify="left",
        ).pack(fill="x", pady=(0, 8))

        btn_row = tk.Frame(inner, bg="#FFFFFF")
        btn_row.pack(fill="x", side="bottom")

        def _view():
            self.close()
            if on_view_details:
                on_view_details()

        tk.Button(
            btn_row,
            text="Xem chi tiết",
            bg=ACCENT_BLUE,
            fg="#FFFFFF",
            bd=0,
            font=("Segoe UI", 8, "bold"),
            padx=10,
            pady=4,
            cursor="hand2",
            command=_view,
        ).pack(side="left")

        tk.Button(
            btn_row,
            text="Đóng",
            bg=BG_CARD_INNER,
            fg=TEXT_SECONDARY,
            bd=0,
            font=("Segoe UI", 8),
            padx=10,
            pady=4,
            cursor="hand2",
            command=self.close,
        ).pack(side="right")

        if sys.platform == "win32":
            try:
                import winsound
                winsound.MessageBeep(winsound.MB_ICONHAND)
            except Exception:
                pass

        self._after_id = self.win.after(auto_close_ms, self.close)

    def close(self) -> None:
        try:
            if getattr(self, "_after_id", None):
                self.win.after_cancel(self._after_id)
        except Exception:
            pass
        try:
            if self.win.winfo_exists():
                self.win.destroy()
        except Exception:
            pass


class PrivacyGuardDesktopApp:
    """Main Native Windows Desktop Application (Light Mode + 3-Thread Sensors + Tray)."""

    def __init__(
        self,
        db_path: Optional[str] = None,
        config_path: Optional[str] = None,
        polling_interval: float = 2.0,
        start_guard: bool = True,
        start_tray: bool = True,
        enable_single_instance: bool = True,
        ipc_port: int = SINGLE_INSTANCE_PORT,
    ):
        self.db_path = db_path or get_default_db_path()
        self.config_path = config_path or get_default_config_path()
        self.polling_interval = float(polling_interval)
        self.ipc_port = ipc_port

        self._exiting = False
        self._busy = False
        self._current_page = "protect"
        self._alerts: List[Dict[str, Any]] = []
        self._filtered_logs: List[Dict[str, Any]] = []
        self._last_alert_signature: str = ""
        self._seen_alert_ids: set[Any] = set()
        self._initial_load_done = False
        self._tray_icon: Optional[pystray.Icon] = None
        self._ipc_sock: Optional[socket.socket] = None
        self._active_popup: Optional[FloatingAlertPopup] = None
        self._dynamic_wrap_labels: List[tk.Label] = []
        self._current_wrap_width: int = 640

        self.guard_service = RealtimeGuardService(
            db_path=self.db_path,
            config_path=self.config_path,
            polling_interval_sec=self.polling_interval,
            enable_toast=True,
            poll_sysmon=True,
        )
        self.guard_service.notifier.app_id = "ANSV — An Ninh Số Việt"
        self.guard_service.add_alert_callback(self._on_realtime_alert)
        self.sensor_manager = RealtimeSensorManager(
            store=self.guard_service.store,
            scam_detector=self.guard_service.scam_detector,
            on_alert=self._on_realtime_alert,
        )

        self.root = tk.Tk()
        self.root.title("ANSV — An Ninh Số Việt")
        self.root.geometry("1080x720")
        self.root.minsize(900, 600)
        self.root.configure(bg=BG_MAIN)
        self.root.protocol("WM_DELETE_WINDOW", self.hide_to_tray)

        ico_path = get_asset_path("icon.ico")
        if ico_path:
            try:
                self.root.iconbitmap(ico_path)
            except Exception as exc:
                logger.debug("Could not set window icon: %s", exc)

        self.toast_enabled_var = tk.BooleanVar(value=True)
        self.log_filter_var = tk.StringVar(value="Tất cả")
        self.url_input_var = tk.StringVar(value="")

        self._configure_ttk_styles()
        self._build_layout()

        if enable_single_instance:
            self._start_ipc_server()
        if start_tray:
            self._start_tray()
        if start_guard:
            # Initial non-blocking snapshot + 3 independent daemon loops
            threading.Thread(target=lambda: self._safe_schedule_snapshot(force=True), daemon=True).start()
            threading.Thread(target=self._fast_sensor_loop, daemon=True, name="PGFastSensorLoop").start()
            threading.Thread(target=self._browser_sensor_loop, daemon=True, name="PGBrowserSensorLoop").start()
            threading.Thread(target=self._sysmon_loop, daemon=True, name="PGSysmonLoop").start()
        else:
            self.refresh_alerts(force=True)

    def _configure_ttk_styles(self) -> None:
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except Exception:
            pass
        style.configure(
            "PG.Treeview",
            background=BG_CARD,
            foreground=TEXT_PRIMARY,
            fieldbackground=BG_CARD,
            rowheight=28,
            font=("Segoe UI", 9),
            borderwidth=0,
        )
        style.configure(
            "PG.Treeview.Heading",
            background=BG_CARD_INNER,
            foreground=TEXT_PRIMARY,
            font=("Segoe UI", 9, "bold"),
            relief="flat",
        )
        style.map(
            "PG.Treeview",
            background=[("selected", "#DBEAFE")],
            foreground=[("selected", TEXT_PRIMARY)],
        )

    # ------------------------------------------------------------------
    # Single-instance IPC
    # ------------------------------------------------------------------
    def _start_ipc_server(self) -> None:
        try:
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("127.0.0.1", self.ipc_port))
            srv.listen(4)
            srv.settimeout(1.0)
            self._ipc_sock = srv
        except OSError as exc:
            logger.debug("IPC server bind failed on %d: %s", self.ipc_port, exc)
            return

        def _listen():
            while not self._exiting and self._ipc_sock is not None:
                try:
                    conn, _ = self._ipc_sock.accept()
                    with conn:
                        data = conn.recv(64)
                        if b"SHOW" in data:
                            try:
                                self.root.after(0, self.show_window)
                            except RuntimeError:
                                pass
                except socket.timeout:
                    continue
                except OSError:
                    break

        threading.Thread(target=_listen, daemon=True, name="PGDesktopIPC").start()

    # ------------------------------------------------------------------
    # UI Construction (Light Mode, zero fixed-height cards)
    # ------------------------------------------------------------------
    def _build_layout(self) -> None:
        self.root.grid_columnconfigure(0, weight=0)
        self.root.grid_columnconfigure(1, weight=1)
        self.root.grid_rowconfigure(0, weight=1)
        self.root.grid_rowconfigure(1, weight=0)

        # Left Sidebar
        self.sidebar = tk.Frame(
            self.root,
            bg=BG_SIDEBAR,
            width=235,
            highlightbackground=BORDER_SUBTLE,
            highlightthickness=1,
        )
        self.sidebar.grid(row=0, column=0, rowspan=2, sticky="nsew")
        self.sidebar.grid_propagate(False)

        brand_frame = tk.Frame(self.sidebar, bg=BG_SIDEBAR, pady=20, padx=18)
        brand_frame.pack(fill="x")
        tk.Label(
            brand_frame,
            text="🛡️ ANSV",
            bg=BG_SIDEBAR,
            fg=TEXT_PRIMARY,
            font=("Segoe UI", 16, "bold"),
            anchor="w",
        ).pack(fill="x")
        tk.Label(
            brand_frame,
            text="An Ninh Số Việt",
            bg=BG_SIDEBAR,
            fg=TEXT_SECONDARY,
            font=("Segoe UI", 9, "bold"),
            anchor="w",
        ).pack(fill="x", pady=(2, 0))

        tk.Frame(self.sidebar, bg=BORDER_SUBTLE, height=1).pack(fill="x", padx=14, pady=(0, 12))

        self.nav_buttons: Dict[str, tk.Button] = {}
        nav_items = [
            ("protect", "🛡️  Bảo vệ trực tiếp"),
            ("logs", "🔔  Nhật ký cảnh báo"),
            ("tools", "🔍  Công cụ kiểm tra"),
            ("settings", "⚙️  Cài đặt"),
        ]
        for key, label in nav_items:
            btn = tk.Button(
                self.sidebar,
                text=label,
                bg=BG_SIDEBAR,
                fg=TEXT_PRIMARY,
                activebackground="#EFF6FF",
                activeforeground=ACCENT_BLUE,
                bd=0,
                relief="flat",
                font=("Segoe UI", 10, "bold"),
                anchor="w",
                padx=16,
                pady=11,
                cursor="hand2",
                command=lambda k=key: self.switch_page(k),
            )
            btn.pack(fill="x", padx=10, pady=3)
            self.nav_buttons[key] = btn

        tk.Label(
            self.sidebar,
            text="Đóng cửa sổ (X) sẽ thu nhỏ\nxuống khay hệ thống để bảo vệ 24/7.",
            bg=BG_SIDEBAR,
            fg="#64748B",
            font=("Segoe UI", 8),
            justify="left",
            padx=16,
            pady=16,
        ).pack(side="bottom", fill="x")

        # Single Page Container (clean pack_forget / pack switching)
        self.page_container = tk.Frame(self.root, bg=BG_MAIN)
        self.page_container.grid(row=0, column=1, sticky="nsew", padx=22, pady=(18, 6))

        # Bottom Status Bar
        status_bar = tk.Frame(
            self.root,
            bg=BG_STATUS_BAR,
            padx=16,
            pady=5,
            highlightbackground=BORDER_SUBTLE,
            highlightthickness=1,
        )
        status_bar.grid(row=1, column=1, sticky="ew")
        self.status_bar_lbl = tk.Label(
            status_bar,
            text="Sẵn sàng — Đang giám sát thời gian thực (5 cảm biến).",
            bg=BG_STATUS_BAR,
            fg=TEXT_SECONDARY,
            font=("Segoe UI", 8),
            anchor="w",
        )
        self.status_bar_lbl.pack(fill="x")

        self.pages: Dict[str, tk.Frame] = {}
        self._build_protect_page()
        self._build_logs_page()
        self._build_tools_page()
        self._build_settings_page()
        self.switch_page("protect")

    def _build_protect_page(self) -> None:
        page = tk.Frame(self.page_container, bg=BG_MAIN)
        self.pages["protect"] = page

        # 1. Status Banner (auto-sizing via padding, no fixed height)
        self.banner_frame = tk.Frame(
            page,
            bg=BANNER_SAFE_BG,
            highlightbackground=BANNER_SAFE_BORDER,
            highlightthickness=2,
            padx=18,
            pady=12,
        )
        self.banner_frame.pack(fill="x", pady=(0, 12))
        self.banner_title_lbl = tk.Label(
            self.banner_frame,
            text="MÁY TÍNH ĐANG ĐƯỢC BẢO VỆ AN TOÀN",
            bg=BANNER_SAFE_BG,
            fg=BANNER_SAFE_FG,
            font=("Segoe UI", 13, "bold"),
            anchor="w",
        )
        self.banner_title_lbl.pack(fill="x")
        self.banner_sub_lbl = tk.Label(
            self.banner_frame,
            text="Khiên bảo vệ thời gian thực & AI chống lừa đảo đang hoạt động.",
            bg=BANNER_SAFE_BG,
            fg=BANNER_SAFE_FG,
            font=("Segoe UI", 9),
            anchor="w",
            wraplength=700,
            justify="left",
        )
        self.banner_sub_lbl.pack(fill="x", pady=(3, 0))

        # 2. Row of 3 Metric Tiles
        metrics_row = tk.Frame(page, bg=BG_MAIN)
        metrics_row.pack(fill="x", pady=(0, 12))
        for col in range(3):
            metrics_row.grid_columnconfigure(col, weight=1, uniform="metric")

        self.tile_shield_val = self._create_metric_tile(
            metrics_row, 0, "Lá chắn hệ thống", "● Đang khởi tạo...", "#D97706"
        )
        self.tile_scam_val = self._create_metric_tile(
            metrics_row, 1, "Cảnh báo lừa đảo", "0", TEXT_PRIMARY
        )
        self.tile_exfil_val = self._create_metric_tile(
            metrics_row, 2, "Rò rỉ dữ liệu", "0", TEXT_PRIMARY
        )

        # 3. 5-Sensor Live Status Strip using equal-weight grid()
        sensor_strip = tk.Frame(
            page,
            bg=BG_CARD,
            highlightbackground=BORDER_SUBTLE,
            highlightthickness=1,
            padx=12,
            pady=10,
        )
        sensor_strip.pack(fill="x", pady=(0, 12))
        tk.Label(
            sensor_strip,
            text="5 Cảm biến tự động đang chạy ngầm:",
            bg=BG_CARD,
            fg=TEXT_SECONDARY,
            font=("Segoe UI", 8, "bold"),
            anchor="w",
        ).pack(fill="x", pady=(0, 6))

        pills_grid = tk.Frame(sensor_strip, bg=BG_CARD)
        pills_grid.pack(fill="x")
        sensor_defs = [
            ("browser", "● Trình duyệt & Web"),
            ("clipboard", "● Clipboard (0.4s)"),
            ("downloads", "● Tệp tải về (0.4s)"),
            ("sysmon", "● Điều khiển từ xa"),
            ("exfil", "● Rò rỉ dữ liệu"),
        ]
        self.sensor_labels: Dict[str, tk.Label] = {}
        for idx, (key, label) in enumerate(sensor_defs):
            pills_grid.grid_columnconfigure(idx, weight=1, uniform="sensor")
            lbl = tk.Label(
                pills_grid,
                text=label,
                bg="#ECFDF5",
                fg="#065F46",
                font=("Segoe UI", 8, "bold"),
                padx=6,
                pady=4,
            )
            lbl.grid(row=0, column=idx, sticky="ew", padx=(0 if idx == 0 else 4, 0))
            self.sensor_labels[key] = lbl

        # 4. Action Buttons
        actions_row = tk.Frame(page, bg=BG_MAIN)
        actions_row.pack(fill="x", pady=(0, 10))

        self.btn_scan = tk.Button(
            actions_row,
            text="Quét hệ thống ngay",
            bg=ACCENT_BLUE,
            fg="#FFFFFF",
            activebackground=ACCENT_BLUE_HOVER,
            activeforeground="#FFFFFF",
            bd=0,
            font=("Segoe UI", 10, "bold"),
            padx=16,
            pady=8,
            cursor="hand2",
            command=self.trigger_scan_now,
        )
        self.btn_scan.pack(side="left", padx=(0, 10))

        self.btn_reviewed = tk.Button(
            actions_row,
            text="Đánh dấu đã xem",
            bg=BG_CARD,
            fg=TEXT_PRIMARY,
            activebackground=BG_CARD_INNER,
            activeforeground=TEXT_PRIMARY,
            highlightbackground=BORDER_SUBTLE,
            highlightthickness=1,
            bd=0,
            font=("Segoe UI", 10),
            padx=14,
            pady=8,
            cursor="hand2",
            command=self.mark_all_reviewed,
        )
        self.btn_reviewed.pack(side="left")

        self.live_more_lbl = tk.Label(
            actions_row,
            text="",
            bg=BG_MAIN,
            fg=TEXT_SECONDARY,
            font=("Segoe UI", 8),
        )
        self.live_more_lbl.pack(side="right")

        # 5. Scrollable Alert Cards List (max 6 cards to stay ultra-fast)
        tk.Label(
            page,
            text="Cảnh báo gần đây",
            bg=BG_MAIN,
            fg=TEXT_PRIMARY,
            font=("Segoe UI", 11, "bold"),
            anchor="w",
        ).pack(fill="x", pady=(0, 6))

        self.protect_scroll_container, self.protect_cards_frame = self._create_scrollable_frame(page)
        self.protect_scroll_container.pack(fill="both", expand=True)

    def _build_logs_page(self) -> None:
        page = tk.Frame(self.page_container, bg=BG_MAIN)
        self.pages["logs"] = page

        top_bar = tk.Frame(page, bg=BG_MAIN)
        top_bar.pack(fill="x", pady=(0, 10))

        tk.Label(
            top_bar,
            text="🔔 Nhật ký cảnh báo",
            bg=BG_MAIN,
            fg=TEXT_PRIMARY,
            font=("Segoe UI", 14, "bold"),
        ).pack(side="left")

        tk.Button(
            top_bar,
            text="Xóa nhật ký",
            bg="#DC2626",
            fg="#FFFFFF",
            activebackground="#B91C1C",
            bd=0,
            font=("Segoe UI", 9, "bold"),
            padx=12,
            pady=6,
            cursor="hand2",
            command=self.clear_alert_history,
        ).pack(side="right", padx=(8, 0))

        tk.Button(
            top_bar,
            text="Đánh dấu đã xem",
            bg=BG_CARD,
            fg=TEXT_PRIMARY,
            activebackground=BG_CARD_INNER,
            highlightbackground=BORDER_SUBTLE,
            highlightthickness=1,
            bd=0,
            font=("Segoe UI", 9),
            padx=12,
            pady=6,
            cursor="hand2",
            command=self.mark_all_reviewed,
        ).pack(side="right", padx=(8, 0))

        filter_menu = tk.OptionMenu(
            top_bar,
            self.log_filter_var,
            "Tất cả",
            "Chống lừa đảo",
            "Rò rỉ dữ liệu",
            command=lambda _: self._render_logs_table(),
        )
        filter_menu.configure(
            bg=BG_CARD,
            fg=TEXT_PRIMARY,
            activebackground=BG_CARD_INNER,
            activeforeground=TEXT_PRIMARY,
            highlightthickness=1,
            highlightbackground=BORDER_SUBTLE,
            bd=0,
            font=("Segoe UI", 9),
        )
        filter_menu["menu"].configure(bg=BG_CARD, fg=TEXT_PRIMARY)
        filter_menu.pack(side="right")

        # Fast ttk.Treeview table (handles hundreds of alerts with zero lag/overlap)
        tree_frame = tk.Frame(
            page,
            bg=BG_CARD,
            highlightbackground=BORDER_SUBTLE,
            highlightthickness=1,
        )
        tree_frame.pack(fill="both", expand=True, pady=(0, 10))

        cols = ("time", "category", "severity", "title", "status")
        self.logs_tree = ttk.Treeview(
            tree_frame,
            columns=cols,
            show="headings",
            style="PG.Treeview",
            selectmode="browse",
        )
        self.logs_tree.heading("time", text="Thời gian")
        self.logs_tree.heading("category", text="Phân loại")
        self.logs_tree.heading("severity", text="Mức độ")
        self.logs_tree.heading("title", text="Tiêu đề cảnh báo")
        self.logs_tree.heading("status", text="Trạng thái")

        self.logs_tree.column("time", width=135, stretch=False)
        self.logs_tree.column("category", width=120, stretch=False)
        self.logs_tree.column("severity", width=110, stretch=False)
        self.logs_tree.column("title", width=320, stretch=True)
        self.logs_tree.column("status", width=85, stretch=False)

        tree_scroll = tk.Scrollbar(tree_frame, orient="vertical", command=self.logs_tree.yview)
        self.logs_tree.configure(yscrollcommand=tree_scroll.set)
        self.logs_tree.pack(side="left", fill="both", expand=True)
        tree_scroll.pack(side="right", fill="y")
        self.logs_tree.bind("<<TreeviewSelect>>", self._on_log_row_selected)

        # Detail panel for the selected row
        self.log_detail_card = tk.Frame(
            page,
            bg=BG_CARD,
            highlightbackground=BORDER_SUBTLE,
            highlightthickness=1,
            padx=14,
            pady=12,
        )
        self.log_detail_card.pack(fill="x")
        self.log_detail_title = tk.Label(
            self.log_detail_card,
            text="Chọn một dòng trong bảng trên để xem chi tiết và khuyến nghị.",
            bg=BG_CARD,
            fg=TEXT_PRIMARY,
            font=("Segoe UI", 10, "bold"),
            anchor="w",
        )
        self.log_detail_title.pack(fill="x")
        self.log_detail_body = tk.Label(
            self.log_detail_card,
            text="",
            bg=BG_CARD,
            fg=TEXT_SECONDARY,
            font=("Segoe UI", 9),
            anchor="w",
            wraplength=720,
            justify="left",
        )
        self.log_detail_body.pack(fill="x", pady=(4, 8))
        self.log_detail_actions = tk.Frame(self.log_detail_card, bg=BG_CARD)
        self.log_detail_actions.pack(fill="x")

    def _build_tools_page(self) -> None:
        page = tk.Frame(self.page_container, bg=BG_MAIN)
        self.pages["tools"] = page

        tk.Label(
            page,
            text="🔍 Công cụ kiểm tra nhanh Link / Trang web (Tùy chọn)",
            bg=BG_MAIN,
            fg=TEXT_PRIMARY,
            font=("Segoe UI", 14, "bold"),
            anchor="w",
        ).pack(fill="x", pady=(0, 6))
        tk.Label(
            page,
            text="Bình thường ANSV đã tự động quét khi bạn lướt web hoặc copy link. Bạn cũng có thể dán link vào đây để kiểm tra thủ công bằng AI.",
            bg=BG_MAIN,
            fg=TEXT_SECONDARY,
            font=("Segoe UI", 9),
            anchor="w",
            wraplength=740,
            justify="left",
        ).pack(fill="x", pady=(0, 12))

        checker_card = tk.Frame(
            page,
            bg=BG_CARD,
            highlightbackground=BORDER_SUBTLE,
            highlightthickness=1,
            padx=16,
            pady=14,
        )
        checker_card.pack(fill="x")

        entry_row = tk.Frame(checker_card, bg=BG_CARD)
        entry_row.pack(fill="x")

        self.url_entry = tk.Entry(
            entry_row,
            textvariable=self.url_input_var,
            bg=BG_MAIN,
            fg=TEXT_PRIMARY,
            insertbackground=TEXT_PRIMARY,
            highlightbackground=BORDER_SUBTLE,
            highlightthickness=1,
            bd=0,
            font=("Segoe UI", 10),
        )
        self.url_entry.pack(side="left", fill="x", expand=True, ipady=7, padx=(0, 8))
        self.url_entry.bind("<Return>", lambda _e: self.trigger_ai_url_check())

        self.btn_check_url = tk.Button(
            entry_row,
            text="Kiểm tra bằng AI",
            bg=ACCENT_BLUE,
            fg="#FFFFFF",
            activebackground=ACCENT_BLUE_HOVER,
            activeforeground="#FFFFFF",
            bd=0,
            font=("Segoe UI", 9, "bold"),
            padx=14,
            pady=8,
            cursor="hand2",
            command=self.trigger_ai_url_check,
        )
        self.btn_check_url.pack(side="right")

        self.url_result_frame = tk.Frame(checker_card, bg=BG_CARD)
        self.url_result_frame.pack(fill="x")

    def _build_settings_page(self) -> None:
        page = tk.Frame(self.page_container, bg=BG_MAIN)
        self.pages["settings"] = page

        tk.Label(
            page,
            text="⚙️ Cài đặt & Trạng thái hệ thống",
            bg=BG_MAIN,
            fg=TEXT_PRIMARY,
            font=("Segoe UI", 14, "bold"),
            anchor="w",
        ).pack(fill="x", pady=(0, 14))

        info_card = tk.Frame(
            page,
            bg=BG_CARD,
            highlightbackground=BORDER_SUBTLE,
            highlightthickness=1,
            padx=18,
            pady=16,
        )
        info_card.pack(fill="x", pady=(0, 14))

        self.lbl_admin_status = tk.Label(
            info_card, text="", bg=BG_CARD, fg=TEXT_PRIMARY, font=("Segoe UI", 10), anchor="w"
        )
        self.lbl_admin_status.pack(fill="x", pady=3)

        self.lbl_sysmon_status = tk.Label(
            info_card, text="", bg=BG_CARD, fg=TEXT_PRIMARY, font=("Segoe UI", 10), anchor="w"
        )
        self.lbl_sysmon_status.pack(fill="x", pady=3)

        dl_loaded = getattr(self.guard_service.scam_detector.dl_classifier, "loaded", False)
        tk.Label(
            info_card,
            text=f"Mô hình AI Chống lừa đảo (Dual-Branch CNN + MLP): {'✅ Đã nạp trọng số' if dl_loaded else '⚠️ Chế độ dự phòng'}",
            bg=BG_CARD,
            fg="#059669" if dl_loaded else "#D97706",
            font=("Segoe UI", 10),
            anchor="w",
        ).pack(fill="x", pady=3)

        tk.Label(
            info_card,
            text=f"Cơ sở dữ liệu: {self.db_path}",
            bg=BG_CARD,
            fg=TEXT_SECONDARY,
            font=("Segoe UI", 9),
            anchor="w",
        ).pack(fill="x", pady=(6, 2))

        tk.Label(
            info_card,
            text=f"Tệp cấu hình: {self.config_path}",
            bg=BG_CARD,
            fg=TEXT_SECONDARY,
            font=("Segoe UI", 9),
            anchor="w",
        ).pack(fill="x", pady=2)

        pref_card = tk.Frame(
            page,
            bg=BG_CARD,
            highlightbackground=BORDER_SUBTLE,
            highlightthickness=1,
            padx=18,
            pady=14,
        )
        pref_card.pack(fill="x", pady=(0, 18))

        tk.Checkbutton(
            pref_card,
            text="Bật thông báo Popup nổi góc màn hình & âm thanh khi phát hiện nguy cơ",
            variable=self.toast_enabled_var,
            bg=BG_CARD,
            fg=TEXT_PRIMARY,
            selectcolor=BG_CARD,
            activebackground=BG_CARD,
            activeforeground=TEXT_PRIMARY,
            font=("Segoe UI", 10),
            command=self._toggle_toast_setting,
        ).pack(anchor="w")

        btn_row = tk.Frame(page, bg=BG_MAIN)
        btn_row.pack(anchor="w")

        tk.Button(
            btn_row,
            text="Xóa danh sách tin cậy",
            bg=BG_CARD,
            fg=TEXT_PRIMARY,
            activebackground=BG_CARD_INNER,
            highlightbackground=BORDER_SUBTLE,
            highlightthickness=1,
            bd=0,
            font=("Segoe UI", 10),
            padx=14,
            pady=10,
            cursor="hand2",
            command=self.clear_trusted_whitelist,
        ).pack(side="left", padx=(0, 10))

        tk.Button(
            btn_row,
            text="Thoát hoàn toàn chương trình",
            bg="#DC2626",
            fg="#FFFFFF",
            activebackground="#B91C1C",
            bd=0,
            font=("Segoe UI", 10, "bold"),
            padx=18,
            pady=10,
            cursor="hand2",
            command=self.exit_completely,
        ).pack(side="left")

    def _create_metric_tile(
        self, parent: tk.Frame, col: int, title: str, initial_val: str, val_color: str
    ) -> tk.Label:
        card = tk.Frame(
            parent,
            bg=BG_CARD,
            highlightbackground=BORDER_SUBTLE,
            highlightthickness=1,
            padx=14,
            pady=12,
        )
        pad_right = 10 if col < 2 else 0
        card.grid(row=0, column=col, sticky="nsew", padx=(0, pad_right))

        tk.Label(
            card,
            text=title,
            bg=BG_CARD,
            fg=TEXT_SECONDARY,
            font=("Segoe UI", 9, "bold"),
            anchor="w",
        ).pack(fill="x")

        val_lbl = tk.Label(
            card,
            text=initial_val,
            bg=BG_CARD,
            fg=val_color,
            font=("Segoe UI", 15, "bold"),
            anchor="w",
        )
        val_lbl.pack(fill="x", pady=(4, 0))
        return val_lbl

    def _create_scrollable_frame(self, parent: tk.Frame) -> tuple[tk.Frame, tk.Frame]:
        wrapper = tk.Frame(parent, bg=BG_MAIN)
        canvas = tk.Canvas(wrapper, bg=BG_MAIN, highlightthickness=0, bd=0)
        scrollbar = tk.Scrollbar(wrapper, orient="vertical", command=canvas.yview)
        inner = tk.Frame(canvas, bg=BG_MAIN)

        inner.bind(
            "<Configure>",
            lambda e: canvas.configure(scrollregion=canvas.bbox("all")),
        )
        win_id = canvas.create_window((0, 0), window=inner, anchor="nw")

        def _on_canvas_configure(event: Any) -> None:
            canvas.itemconfig(win_id, width=event.width)
            new_wrap = max(360, event.width - 72)
            self._current_wrap_width = new_wrap
            for lbl in list(self._dynamic_wrap_labels):
                try:
                    if lbl.winfo_exists():
                        lbl.configure(wraplength=new_wrap)
                except Exception:
                    pass

        canvas.bind("<Configure>", _on_canvas_configure)
        canvas.configure(yscrollcommand=scrollbar.set)

        def _on_mousewheel(event: Any) -> None:
            try:
                canvas.yview_scroll(int(-1 * (event.delta / 120)), "units")
            except Exception:
                pass

        canvas.bind("<Enter>", lambda e: canvas.bind_all("<MouseWheel>", _on_mousewheel))
        canvas.bind("<Leave>", lambda e: canvas.unbind_all("<MouseWheel>"))

        canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
        return wrapper, inner

    # ------------------------------------------------------------------
    # Navigation & Non-Blocking Rendering
    # ------------------------------------------------------------------
    def switch_page(self, key: str) -> None:
        self._current_page = key
        for k, frame in self.pages.items():
            if k == key:
                frame.pack(fill="both", expand=True)
            else:
                frame.pack_forget()

        for k, btn in self.nav_buttons.items():
            if k == key:
                btn.configure(bg="#EFF6FF", fg=ACCENT_BLUE)
            else:
                btn.configure(bg=BG_SIDEBAR, fg=TEXT_SECONDARY)

        if key == "settings":
            self._update_settings_async()
        elif key == "logs":
            self._render_logs_table()

    def _update_settings_async(self) -> None:
        def _worker():
            admin_ok = is_admin()
            sysmon_ok, sysmon_desc = self.guard_service.check_sysmon_status()
            if not self._exiting:
                try:
                    self.root.after(
                        0, lambda: self._apply_settings_labels(admin_ok, sysmon_ok, sysmon_desc)
                    )
                except RuntimeError:
                    pass

        threading.Thread(target=_worker, daemon=True).start()

    def _apply_settings_labels(self, admin_ok: bool, sysmon_ok: bool, sysmon_desc: str) -> None:
        self.lbl_admin_status.configure(
            text=f"Quyền Administrator: {'✅ Đã cấp quyền' if admin_ok else '⚠️ Chưa có quyền Admin'}",
            fg="#059669" if admin_ok else "#D97706",
        )
        self.lbl_sysmon_status.configure(
            text=f"Dịch vụ Sysmon64 / Event 22: {'✅ ' + sysmon_desc if sysmon_ok else '⚠️ ' + sysmon_desc}",
            fg="#059669" if sysmon_ok else "#D97706",
        )

    def _render_alert_cards(self, parent: tk.Frame, alerts: List[Dict[str, Any]]) -> None:
        self._dynamic_wrap_labels.clear()
        for child in parent.winfo_children():
            child.destroy()

        if not alerts:
            empty = tk.Frame(
                parent,
                bg=BG_CARD,
                highlightbackground=BORDER_SUBTLE,
                highlightthickness=1,
                padx=18,
                pady=20,
            )
            empty.pack(fill="x", pady=6)
            tk.Label(
                empty,
                text="Chưa có cảnh báo nào.",
                bg=BG_CARD,
                fg=TEXT_PRIMARY,
                font=("Segoe UI", 11, "bold"),
                anchor="w",
            ).pack(fill="x")
            sub = tk.Label(
                empty,
                text="5 cảm biến đang giám sát liên tục. Mọi đường link giả mạo, tin nhắn lừa đảo hay tệp nguy hiểm sẽ được tự động phát hiện.",
                bg=BG_CARD,
                fg=TEXT_SECONDARY,
                font=("Segoe UI", 9),
                anchor="w",
                wraplength=self._current_wrap_width,
                justify="left",
            )
            sub.pack(fill="x", pady=(4, 0))
            self._dynamic_wrap_labels.append(sub)
            return

        for alt in alerts[:6]:
            is_scam = alt.get("category") == "ANTI_SCAM"
            card = tk.Frame(
                parent,
                bg=BG_CARD,
                highlightbackground="#FCA5A5" if is_scam else BORDER_SUBTLE,
                highlightthickness=1,
                padx=16,
                pady=12,
            )
            card.pack(fill="x", pady=(0, 10))

            top_row = tk.Frame(card, bg=BG_CARD)
            top_row.pack(fill="x")

            pill_bg = "#DC2626" if is_scam else "#0284C7"
            pill_txt = "CHỐNG LỪA ĐẢO" if is_scam else "RÒ RỈ DỮ LIỆU"
            tk.Label(
                top_row,
                text=pill_txt,
                bg=pill_bg,
                fg="#FFFFFF",
                font=("Segoe UI", 8, "bold"),
                padx=8,
                pady=2,
            ).pack(side="left")

            status_suffix = " · Đã xem" if alt.get("status") == "reviewed" else " · Mới"
            tk.Label(
                top_row,
                text=f"  {alt.get('timestamp', '')}{status_suffix}",
                bg=BG_CARD,
                fg=TEXT_SECONDARY,
                font=("Segoe UI", 8),
            ).pack(side="left")

            sev = alt.get("severity", "Thấp")
            score_100 = int(round(float(alt.get("score_100") or 0.0)))
            sev_bg = (
                "#FEF2F2"
                if sev in {"Cao", "Nghiêm trọng"}
                else ("#FFFBEB" if sev == "Trung bình" else "#ECFDF5")
            )
            sev_fg = (
                "#991B1B"
                if sev in {"Cao", "Nghiêm trọng"}
                else ("#92400E" if sev == "Trung bình" else "#065F46")
            )
            tk.Label(
                top_row,
                text=f"{sev} {score_100}/100",
                bg=sev_bg,
                fg=sev_fg,
                font=("Segoe UI", 9, "bold"),
                padx=8,
                pady=2,
            ).pack(side="right")

            title_lbl = tk.Label(
                card,
                text=str(alt.get("user_title") or ""),
                bg=BG_CARD,
                fg=TEXT_PRIMARY,
                font=("Segoe UI", 11, "bold"),
                anchor="w",
                wraplength=self._current_wrap_width,
                justify="left",
            )
            title_lbl.pack(fill="x", pady=(8, 4))
            self._dynamic_wrap_labels.append(title_lbl)

            summary_lbl = tk.Label(
                card,
                text=str(alt.get("user_summary") or ""),
                bg=BG_CARD,
                fg=TEXT_SECONDARY,
                font=("Segoe UI", 9),
                anchor="w",
                wraplength=self._current_wrap_width,
                justify="left",
            )
            summary_lbl.pack(fill="x", pady=(0, 8))
            self._dynamic_wrap_labels.append(summary_lbl)

            rec_box = tk.Frame(
                card,
                bg=BANNER_WARN_BG,
                highlightbackground=BANNER_WARN_BORDER,
                highlightthickness=1,
                padx=10,
                pady=8,
            )
            rec_box.pack(fill="x", pady=(0, 8))
            rec_lbl = tk.Label(
                rec_box,
                text=f"⚠️ Khuyến nghị: {alt.get('recommended_action', '')}",
                bg=BANNER_WARN_BG,
                fg=BANNER_WARN_FG,
                font=("Segoe UI", 9, "bold"),
                anchor="w",
                wraplength=max(320, self._current_wrap_width - 24),
                justify="left",
            )
            rec_lbl.pack(fill="x")
            self._dynamic_wrap_labels.append(rec_lbl)

            bot_row = tk.Frame(card, bg=BG_CARD)
            bot_row.pack(fill="x")
            tk.Button(
                bot_row,
                text="Chi tiết kỹ thuật",
                bg=BG_CARD_INNER,
                fg=TEXT_SECONDARY,
                activebackground=BORDER_SUBTLE,
                activeforeground=TEXT_PRIMARY,
                bd=0,
                font=("Segoe UI", 8),
                padx=10,
                pady=4,
                cursor="hand2",
                command=lambda a=alt: self._show_technical_details(a),
            ).pack(side="right")

            dest_candidate = str(alt.get("dest_str") or "").strip()
            if is_scam and dest_candidate and "." in dest_candidate:
                tk.Button(
                    bot_row,
                    text="Tin cậy nguồn này",
                    bg="#ECFDF5",
                    fg="#065F46",
                    activebackground="#D1FAE5",
                    activeforeground="#065F46",
                    bd=0,
                    font=("Segoe UI", 8, "bold"),
                    padx=10,
                    pady=4,
                    cursor="hand2",
                    command=lambda a=alt: self.trust_alert_source(a),
                ).pack(side="right", padx=(0, 8))

    def _render_logs_table(self) -> None:
        flt = self.log_filter_var.get()
        items = list(self._alerts)
        if flt == "Chống lừa đảo":
            items = [a for a in items if a.get("category") == "ANTI_SCAM"]
        elif flt == "Rò rỉ dữ liệu":
            items = [a for a in items if a.get("category") != "ANTI_SCAM"]
        self._filtered_logs = items

        for row_id in self.logs_tree.get_children():
            self.logs_tree.delete(row_id)

        for idx, alt in enumerate(items):
            cat_label = "Chống lừa đảo" if alt.get("category") == "ANTI_SCAM" else "Rò rỉ dữ liệu"
            sev_label = f"{alt.get('severity', 'Thấp')} ({int(round(float(alt.get('score_100') or 0)))}/100)"
            status_label = "Đã xem" if alt.get("status") == "reviewed" else "Mới"
            self.logs_tree.insert(
                "",
                "end",
                iid=str(idx),
                values=(
                    alt.get("timestamp", ""),
                    cat_label,
                    sev_label,
                    alt.get("user_title", ""),
                    status_label,
                ),
            )

    def _on_log_row_selected(self, _event: Any) -> None:
        sel = self.logs_tree.selection()
        if not sel:
            return
        try:
            idx = int(sel[0])
            alt = self._filtered_logs[idx]
        except Exception:
            return

        self.log_detail_title.configure(text=str(alt.get("user_title") or ""))
        self.log_detail_body.configure(
            text=f"{alt.get('user_summary', '')}\n⚠️ Khuyến nghị: {alt.get('recommended_action', '')}"
        )
        for child in self.log_detail_actions.winfo_children():
            child.destroy()

        tk.Button(
            self.log_detail_actions,
            text="Chi tiết kỹ thuật",
            bg=BG_CARD_INNER,
            fg=TEXT_SECONDARY,
            bd=0,
            font=("Segoe UI", 8),
            padx=10,
            pady=4,
            cursor="hand2",
            command=lambda a=alt: self._show_technical_details(a),
        ).pack(side="right")

        dest_candidate = str(alt.get("dest_str") or "").strip()
        if alt.get("category") == "ANTI_SCAM" and dest_candidate and "." in dest_candidate:
            tk.Button(
                self.log_detail_actions,
                text="Tin cậy nguồn này",
                bg="#ECFDF5",
                fg="#065F46",
                bd=0,
                font=("Segoe UI", 8, "bold"),
                padx=10,
                pady=4,
                cursor="hand2",
                command=lambda a=alt: self.trust_alert_source(a),
            ).pack(side="right", padx=(0, 8))

    def _show_technical_details(self, alert: Dict[str, Any]) -> None:
        win = tk.Toplevel(self.root)
        win.title("Chi tiết kỹ thuật (Dành cho chuyên gia)")
        win.geometry("660x480")
        win.configure(bg=BG_MAIN)

        info = (
            f"Tiến trình: {alert.get('proc_name')} (PID: {alert.get('pid')})\n"
            f"Đường dẫn: {alert.get('exe_path') or 'Không rõ'}\n"
            f"Phân loại: {alert.get('category')} | Detector: {alert.get('detector')}\n"
            f"Đích mạng: {alert.get('dest_str') or 'Không có'}\n"
            f"Dung lượng gửi: {alert.get('bytes_formatted')}\n"
        )
        if alert.get("suggested_firewall_rule"):
            info += f"Lệnh Firewall tham khảo:\n{alert['suggested_firewall_rule']}\n"
        info += "\n--- Dữ liệu JSON gốc ---\n"
        info += json.dumps(alert.get("raw_evidence") or {}, ensure_ascii=False, indent=2)

        txt = scrolledtext.ScrolledText(
            win,
            bg=BG_CARD,
            fg=TEXT_PRIMARY,
            font=("Consolas", 9),
            wrap="word",
            bd=0,
            padx=12,
            pady=12,
        )
        txt.pack(fill="both", expand=True, padx=12, pady=12)
        txt.insert("1.0", info)
        txt.configure(state="disabled")

    def _fetch_snapshot(self) -> tuple[List[Dict[str, Any]], bool, str]:
        alerts = load_realtime_alerts(db_path=self.db_path, limit=50)
        alerts.sort(
            key=lambda a: (
                1 if a.get("category") == "ANTI_SCAM" else 0,
                float(a.get("ts") or 0.0),
            ),
            reverse=True,
        )
        sysmon_ok, sysmon_desc = self.guard_service.check_sysmon_status()
        return alerts, sysmon_ok, sysmon_desc

    def _apply_snapshot(
        self,
        alerts: List[Dict[str, Any]],
        sysmon_ok: bool,
        sysmon_desc: str,
        force: bool = False,
        popup_new: bool = False,
    ) -> None:
        if self._exiting:
            return

        current_ids = {a.get("alert_id") for a in alerts if a.get("alert_id") is not None}
        new_alerts: List[Dict[str, Any]] = []
        if self._initial_load_done and popup_new:
            new_alerts = [
                a for a in alerts
                if a.get("alert_id") is not None
                and a.get("alert_id") not in self._seen_alert_ids
                and a.get("status", "new") == "new"
            ]
        self._seen_alert_ids.update(current_ids)
        self._initial_load_done = True

        self._alerts = alerts
        sig = json.dumps(
            [(a.get("alert_id"), a.get("status"), a.get("score_100")) for a in alerts[:30]]
        )

        if sysmon_ok:
            self.tile_shield_val.configure(text="● Đang bật", fg="#059669")
        else:
            self.tile_shield_val.configure(text="● Thiếu quyền Admin", fg="#D97706")

        scam_count = sum(1 for a in alerts if a.get("category") == "ANTI_SCAM")
        exfil_count = sum(1 for a in alerts if a.get("category") != "ANTI_SCAM")
        self.tile_scam_val.configure(
            text=str(scam_count),
            fg="#DC2626" if scam_count else TEXT_PRIMARY,
        )
        self.tile_exfil_val.configure(
            text=str(exfil_count),
            fg="#D97706" if exfil_count else TEXT_PRIMARY,
        )

        self.live_more_lbl.configure(
            text="Xem đầy đủ tại Nhật ký cảnh báo" if len(alerts) > 6 else ""
        )

        banner = compute_banner_state(alerts)
        self.banner_frame.configure(bg=banner["bg"], highlightbackground=banner["border"])
        self.banner_title_lbl.configure(text=banner["title"], bg=banner["bg"], fg=banner["fg"])
        self.banner_sub_lbl.configure(text=banner["subtitle"], bg=banner["bg"], fg=banner["fg"])

        if force or sig != self._last_alert_signature:
            self._last_alert_signature = sig
            self._render_alert_cards(self.protect_cards_frame, alerts)
            if self._current_page == "logs":
                self._render_logs_table()

        if self._current_page == "settings":
            self._apply_settings_labels(is_admin(), sysmon_ok, sysmon_desc)

        if self._tray_icon is not None:
            try:
                self._tray_icon.title = f"ANSV - An Ninh Số Việt ({len(alerts)} cảnh báo)"
            except Exception:
                pass

        if new_alerts and self.toast_enabled_var.get():
            top_new = max(new_alerts, key=lambda a: float(a.get("score_100") or 0.0))
            self.show_floating_popup(top_new)

    def refresh_alerts(self, force: bool = False, popup_new: bool = False) -> None:
        """Synchronous refresh helper (used in unit tests or explicit main-thread calls)."""
        alerts, sysmon_ok, sysmon_desc = self._fetch_snapshot()
        self._apply_snapshot(alerts, sysmon_ok, sysmon_desc, force=force, popup_new=popup_new)

    def show_floating_popup(self, alert: Dict[str, Any]) -> None:
        """Show a custom topmost floating alert popup in the bottom-right corner."""
        try:
            if self._active_popup is not None:
                self._active_popup.close()
            self._active_popup = FloatingAlertPopup(
                self.root,
                alert,
                on_view_details=self.show_window,
            )
        except Exception as exc:
            logger.debug("FloatingAlertPopup error: %s", exc)

    # ------------------------------------------------------------------
    # AI URL / Webpage Checker (Tools Tab)
    # ------------------------------------------------------------------
    def trigger_ai_url_check(self) -> None:
        raw_url = (self.url_input_var.get() or "").strip()
        if not raw_url:
            self.status_bar_lbl.configure(text="Vui lòng nhập hoặc dán đường link cần kiểm tra.")
            return
        if self._busy:
            return
        self._set_buttons_busy(True, self.btn_check_url)
        self.status_bar_lbl.configure(text=f"AI đang phân tích link & cấu trúc trang: {raw_url}...")

        def _worker():
            try:
                res = self.guard_service.scam_detector.analyze_url(raw_url, fetch_html=True)
                if not self._exiting:
                    self.root.after(0, lambda: self._render_url_check_result(res))
            except Exception as exc:
                if not self._exiting:
                    self.root.after(0, lambda: self._finish_bg_error(f"Lỗi phân tích link: {exc}"))

        threading.Thread(target=_worker, daemon=True).start()

    def _render_url_check_result(self, res: Dict[str, Any]) -> None:
        self._set_buttons_busy(False)
        for child in self.url_result_frame.winfo_children():
            child.destroy()

        is_phish = bool(res.get("is_phishing"))
        bg = BANNER_DANGER_BG if is_phish else BANNER_SAFE_BG
        border = BANNER_DANGER_BORDER if is_phish else BANNER_SAFE_BORDER
        fg = BANNER_DANGER_FG if is_phish else BANNER_SAFE_FG

        box = tk.Frame(
            self.url_result_frame,
            bg=bg,
            highlightbackground=border,
            highlightthickness=1,
            padx=12,
            pady=10,
        )
        box.pack(fill="x", pady=(10, 0))

        score_100 = float(res.get("score_100") or 0.0)
        url_pct = int(round(float(res.get("url_prob") or 0.0) * 100))
        html_pct = int(round(float(res.get("html_prob") or 0.0) * 100))
        latency = float(res.get("latency_ms") or 0.0)

        tk.Label(
            box,
            text=f"{res.get('user_title')}  (Rủi ro AI: {score_100:.0f}/100 · {latency:.1f}ms)",
            bg=bg,
            fg=fg,
            font=("Segoe UI", 10, "bold"),
            anchor="w",
        ).pack(fill="x")

        tk.Label(
            box,
            text=str(res.get("user_summary") or ""),
            bg=bg,
            fg=fg,
            font=("Segoe UI", 9),
            anchor="w",
            wraplength=700,
            justify="left",
        ).pack(fill="x", pady=(2, 4))

        html_note = (
            f"Nội dung HTML trang: {html_pct}%"
            if res.get("has_html")
            else "Nội dung HTML trang: Không tải được (chỉ phân tích Link)"
        )
        tk.Label(
            box,
            text=f"• Phân tích Link (1D-CNN): {url_pct}%   |   • {html_note}",
            bg=bg,
            fg=fg,
            font=("Segoe UI", 8, "bold"),
            anchor="w",
        ).pack(fill="x")

        reasons = list(res.get("url_reasons") or []) + list(res.get("html_reasons") or [])
        if reasons:
            tk.Label(
                box,
                text="Dấu hiệu phát hiện: " + "; ".join(reasons[:4]),
                bg=bg,
                fg=fg,
                font=("Segoe UI", 8),
                anchor="w",
                wraplength=700,
                justify="left",
            ).pack(fill="x", pady=(2, 0))

        self.status_bar_lbl.configure(text="Đã hoàn tất phân tích AI cho đường link.")

    # ------------------------------------------------------------------
    # 3 Independent Background Sensor Loops
    # ------------------------------------------------------------------
    def _fast_sensor_loop(self) -> None:
        """Thread 1 (0.4s): Clipboard + Downloads watcher only (zero HTTP/network)."""
        while not self._exiting:
            if not self.guard_service.is_paused():
                try:
                    created = self.sensor_manager.poll_fast()
                    if created > 0 and not self._exiting:
                        self._safe_schedule_snapshot(force=True)
                except Exception as exc:
                    logger.debug("Fast sensor loop error: %s", exc)
            time.sleep(0.4)

    def _browser_sensor_loop(self) -> None:
        """Thread 2 (1.2s): Browser History + Window Title sensor."""
        while not self._exiting:
            if not self.guard_service.is_paused():
                try:
                    created = self.sensor_manager.poll_browser()
                    if created > 0 and not self._exiting:
                        self._safe_schedule_snapshot(force=True)
                except Exception as exc:
                    logger.debug("Browser sensor loop error: %s", exc)
            slept = 0.0
            while not self._exiting and slept < 1.2:
                time.sleep(0.3)
                slept += 0.3

    def _sysmon_loop(self) -> None:
        """Thread 3 (2.0s): LiveSysmonCollector + RealtimeGuardService."""
        try:
            self.guard_service.prepare_live()
        except Exception as exc:
            logger.debug("prepare_live error: %s", exc)

        while not self._exiting:
            if not self.guard_service.is_paused():
                try:
                    sysmon_ok, _ = self.guard_service.check_sysmon_status()
                    created = self.guard_service.scan_now(poll_sysmon=sysmon_ok)
                    if created > 0 and not self._exiting:
                        self._safe_schedule_snapshot(force=True)
                except Exception as exc:
                    logger.debug("Sysmon loop error: %s", exc)

            slept = 0.0
            while not self._exiting and slept < self.polling_interval:
                time.sleep(0.25)
                slept += 0.25

    # ------------------------------------------------------------------
    # Actions
    # ------------------------------------------------------------------
    def _on_realtime_alert(self, alert_data: Dict[str, Any]) -> None:
        if self._exiting:
            return
        try:
            norm = normalize_alert_for_ui(alert_data)
            if self.toast_enabled_var.get():
                self.root.after(0, lambda a=norm: self.show_floating_popup(a))
            self._safe_schedule_snapshot(force=True)
        except Exception:
            pass

    def _set_buttons_busy(self, busy: bool, active_btn: Optional[tk.Button] = None) -> None:
        self._busy = busy
        defaults = [
            (self.btn_scan, "Quét hệ thống ngay"),
            (self.btn_check_url, "Kiểm tra bằng AI"),
            (self.btn_reviewed, "Đánh dấu đã xem"),
        ]
        for btn, label in defaults:
            if busy:
                btn.configure(
                    state="disabled",
                    text="Đang xử lý..." if btn is active_btn else label,
                )
            else:
                btn.configure(state="normal", text=label)

    def trigger_scan_now(self) -> None:
        if self._busy:
            return
        self._set_buttons_busy(True, self.btn_scan)
        self.status_bar_lbl.configure(text="Đang quét 5 cảm biến & Sysmon...")

        def _worker():
            try:
                self.guard_service._monitoring_since = max(
                    0.0, self.guard_service._monitoring_since - 600.0
                )
                sysmon_ok, _ = self.guard_service.check_sysmon_status()
                s_cnt = self.sensor_manager.poll_all()
                new_cnt = self.guard_service.scan_now(poll_sysmon=sysmon_ok) + s_cnt
                alerts, s_ok, s_desc = self._fetch_snapshot()
                msg = f"Quét hoàn tất: phát hiện {new_cnt} cảnh báo mới."
                if not self._exiting:
                    self.root.after(
                        0,
                        lambda: self._finish_bg_action(alerts, s_ok, s_desc, msg, popup_new=(new_cnt > 0)),
                    )
            except Exception as exc:
                if not self._exiting:
                    self.root.after(0, lambda: self._finish_bg_error(f"Lỗi quét: {exc}"))

        threading.Thread(target=_worker, daemon=True).start()

    def _finish_bg_action(
        self,
        alerts: List[Dict[str, Any]],
        sysmon_ok: bool,
        sysmon_desc: str,
        status_text: str,
        popup_new: bool = False,
    ) -> None:
        self._set_buttons_busy(False)
        self.status_bar_lbl.configure(text=status_text)
        self._apply_snapshot(alerts, sysmon_ok, sysmon_desc, force=True, popup_new=popup_new)

    def _finish_bg_error(self, err_text: str) -> None:
        self._set_buttons_busy(False)
        self.status_bar_lbl.configure(text=err_text)

    def mark_all_reviewed(self) -> None:
        if self._busy:
            return
        self._set_buttons_busy(True, self.btn_reviewed)
        self.status_bar_lbl.configure(text="Đang đánh dấu đã xem...")

        def _worker():
            try:
                updated = mark_alerts_reviewed(self.db_path)
                alerts, s_ok, s_desc = self._fetch_snapshot()
                msg = f"Đã đánh dấu đã xem {updated} cảnh báo."
                if not self._exiting:
                    self.root.after(
                        0,
                        lambda: self._finish_bg_action(alerts, s_ok, s_desc, msg, popup_new=False),
                    )
            except Exception as exc:
                if not self._exiting:
                    self.root.after(0, lambda: self._finish_bg_error(f"Lỗi cập nhật: {exc}"))

        threading.Thread(target=_worker, daemon=True).start()

    def trust_alert_source(self, alert: Dict[str, Any]) -> None:
        """Save alert's domain to local user whitelist and mark alert as safe/reviewed."""
        raw_dest = str(alert.get("dest_str") or "").strip()
        host = extract_host(raw_dest) or raw_dest.lower()
        parts = [p for p in host.split(".") if p]
        root_domain = ".".join(parts[-2:]) if len(parts) >= 2 else host
        if len(parts) >= 3 and parts[-2] in {"com", "gov", "edu", "net", "org"} and parts[-1] == "vn":
            root_domain = ".".join(parts[-3:])

        if root_domain in ("127.0.0.1", "localhost"):
            if alert.get("alert_id") is not None:
                self.guard_service.store.mark_alert_reviewed(alert.get("alert_id"))
            self.status_bar_lbl.configure(
                text="Không khóa vĩnh viễn 127.0.0.1/localhost để phục vụ kiểm thử; đã đánh dấu đã xem."
            )
            self.refresh_alerts(force=True)
            return

        if root_domain:
            self.guard_service.store.add_trusted_domain(root_domain)
            self.guard_service.scam_detector.set_user_trusted_domains(
                self.guard_service.store.get_trusted_domains()
            )
        if alert.get("alert_id") is not None:
            self.guard_service.store.mark_alert_reviewed(alert.get("alert_id"))

        self.status_bar_lbl.configure(
            text=f"Đã thêm '{root_domain}' vào danh sách tin cậy và đánh dấu an toàn."
        )
        self.refresh_alerts(force=True)

    def clear_trusted_whitelist(self) -> None:
        removed = self.guard_service.store.clear_trusted_domains()
        self.guard_service.scam_detector.set_user_trusted_domains([])
        self.status_bar_lbl.configure(
            text=f"Đã xóa {removed} tên miền khỏi danh sách tin cậy."
        )

    def clear_alert_history(self) -> None:
        if messagebox.askyesno(
            "Xác nhận xóa nhật ký",
            "Bạn có chắc muốn xóa toàn bộ lịch sử cảnh báo?",
            parent=self.root,
        ):
            def _worker():
                try:
                    self.guard_service.store.reset_alerts()
                    alerts, s_ok, s_desc = self._fetch_snapshot()
                    if not self._exiting:
                        self.root.after(
                            0,
                            lambda: self._finish_bg_action(
                                alerts, s_ok, s_desc, "Đã xóa toàn bộ nhật ký cảnh báo.", popup_new=False
                            ),
                        )
                except Exception as exc:
                    if not self._exiting:
                        self.root.after(0, lambda: self._finish_bg_error(f"Lỗi xóa nhật ký: {exc}"))

            threading.Thread(target=_worker, daemon=True).start()

    def _toggle_toast_setting(self) -> None:
        self.guard_service.enable_toast = bool(self.toast_enabled_var.get())

    # ------------------------------------------------------------------
    # Tray & Window Lifecycle
    # ------------------------------------------------------------------
    def _start_tray(self) -> None:
        ico_path = get_asset_path("icon.png") or get_asset_path("icon.ico")
        if ico_path and os.path.exists(ico_path):
            try:
                tray_img = Image.open(ico_path)
            except Exception:
                tray_img = create_shield_icon()
        else:
            tray_img = create_shield_icon()

        menu = Menu(
            MenuItem("Mở giao diện ANSV", lambda i, it: self.root.after(0, self.show_window), default=True),
            MenuItem("Quét hệ thống ngay", lambda i, it: self.root.after(0, self.trigger_scan_now)),
            Menu.SEPARATOR,
            MenuItem("Thoát hoàn toàn", lambda i, it: self.root.after(0, self.exit_completely)),
        )
        self._tray_icon = pystray.Icon(
            name="ANSV",
            icon=tray_img,
            title="ANSV - An Ninh Số Việt (Đang bảo vệ)",
            menu=menu,
        )
        threading.Thread(target=self._tray_icon.run, daemon=True, name="PGDesktopTray").start()

    def hide_to_tray(self) -> None:
        """Hide window to System Tray when user clicks 'X' instead of exiting."""
        self.root.withdraw()
        if self.toast_enabled_var.get():
            self.show_floating_popup({
                "category": "ANTI_SCAM",
                "severity": "Thấp",
                "score_100": 0,
                "user_title": "ANSV — An Ninh Số Việt",
                "user_summary": "ANSV đã thu nhỏ xuống khay hệ thống và vẫn đang bảo vệ bạn.",
            })

    def _safe_schedule_snapshot(self, force: bool = True) -> None:
        try:
            alerts, s_ok, s_desc = self._fetch_snapshot()
            if not self._exiting:
                self.root.after(
                    0,
                    lambda: self._apply_snapshot(alerts, s_ok, s_desc, force=force),
                )
        except RuntimeError:
            pass

    def show_window(self) -> None:
        """Restore window from System Tray and bring to foreground."""
        self.root.deiconify()
        self.root.lift()
        try:
            self.root.focus_force()
        except Exception:
            pass
        threading.Thread(
            target=lambda: self._safe_schedule_snapshot(force=True),
            daemon=True,
        ).start()

    def exit_completely(self) -> None:
        """Stop RealtimeGuardService, Tray icon, IPC server, and quit cleanly."""
        self._exiting = True
        if self._active_popup is not None:
            self._active_popup.close()
        try:
            self.guard_service.stop()
        except Exception:
            pass
        if self._tray_icon is not None:
            try:
                self._tray_icon.stop()
            except Exception:
                pass
        if self._ipc_sock is not None:
            try:
                self._ipc_sock.close()
            except Exception:
                pass
        try:
            self.root.quit()
            self.root.destroy()
        except Exception:
            pass

    def run(self) -> None:
        self.root.mainloop()


def launch_desktop_app(
    db_path: Optional[str] = None,
    config_path: Optional[str] = None,
    polling_interval: float = 2.0,
) -> None:
    """Entry point for launching PrivacyGuard Native Desktop App."""
    if try_signal_existing_instance(SINGLE_INSTANCE_PORT):
        logger.info("Existing PrivacyGuard instance detected; brought window to front.")
        return
    app = PrivacyGuardDesktopApp(
        db_path=db_path,
        config_path=config_path,
        polling_interval=polling_interval,
    )
    app.run()


if __name__ == "__main__":
    launch_desktop_app()
