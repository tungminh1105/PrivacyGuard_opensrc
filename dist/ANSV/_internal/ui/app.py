"""PrivacyGuard - Giao Diện Bảo Vệ Trực Quan & Chống Lừa Đảo Thời Gian Thực.

Ưu tiên trải nghiệm người dùng phổ thông ở Tab 1 ("Bảo vệ trực tiếp"), đồng thời
giữ gọn gàng các tab kỹ thuật/khoa học (Sơ đồ dữ liệu, Khoa học & Mô hình,
Chẩn đoán & Phễu bảo vệ) ở phía sau cho ban giám khảo kiểm tra.
"""

from __future__ import annotations

import html
import json
import logging
import os
import sqlite3
import sys
from typing import Any, Dict, List, Optional

import networkx as nx
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

# Ensure project root is in sys.path
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from core.explain import format_bytes_human  # noqa: E402
from core.paths import get_default_config_path, get_default_db_path, resolve_path  # noqa: E402
from ui.helpers import (  # noqa: E402
    load_realtime_alerts,
    mark_alerts_reviewed,
    normalize_alert_for_ui,
    run_safe_anti_scam_demo,
)

CANONICAL_DB = get_default_db_path()
CANONICAL_CONFIG = get_default_config_path()

logger = logging.getLogger(__name__)

st.set_page_config(
    page_title="PrivacyGuard - Khiên Chống Lừa Đảo & Bảo Vệ Dữ Liệu",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed",
)

st.markdown(
    """
    <style>
    .stApp {
        background-color: #0B1120;
        color: #F8FAFC;
    }
    .main-title {
        font-size: 2.05rem;
        font-weight: 800;
        color: #F8FAFC;
        margin-bottom: 0.2rem;
    }
    .sub-title {
        font-size: 1.02rem;
        color: #94A3B8;
        margin-bottom: 1.2rem;
    }
    .banner-safe {
        background: linear-gradient(135deg, #064E3B 0%, #065F46 100%);
        border: 1px solid #10B981;
        border-left: 8px solid #34D399;
        border-radius: 14px;
        padding: 20px 24px;
        margin-bottom: 18px;
        color: #ECFDF5;
    }
    .banner-warn {
        background: linear-gradient(135deg, #78350F 0%, #92400E 100%);
        border: 1px solid #F59E0B;
        border-left: 8px solid #FBBF24;
        border-radius: 14px;
        padding: 20px 24px;
        margin-bottom: 18px;
        color: #FEF3C7;
    }
    .banner-danger {
        background: linear-gradient(135deg, #7F1D1D 0%, #991B1B 100%);
        border: 1px solid #EF4444;
        border-left: 8px solid #F87171;
        border-radius: 14px;
        padding: 20px 24px;
        margin-bottom: 18px;
        color: #FEF2F2;
    }
    .banner-title {
        font-size: 1.45rem;
        font-weight: 800;
        margin-bottom: 4px;
        letter-spacing: 0.2px;
    }
    .banner-sub {
        font-size: 1.0rem;
        opacity: 0.94;
    }
    .stat-card {
        background: linear-gradient(135deg, #1E293B 0%, #0F172A 100%);
        border: 1px solid #334155;
        border-radius: 12px;
        padding: 16px;
        text-align: center;
        box-shadow: 0 4px 10px rgba(0, 0, 0, 0.25);
        margin-bottom: 10px;
    }
    .stat-icon { font-size: 1.7rem; margin-bottom: 4px; }
    .stat-value { font-size: 1.55rem; font-weight: 800; color: #F8FAFC; margin-bottom: 2px; }
    .stat-label { font-size: 0.95rem; font-weight: 600; color: #CBD5E1; }
    .stat-desc { font-size: 0.82rem; color: #94A3B8; margin-top: 4px; }
    .alert-card {
        background-color: #111827;
        border: 1px solid #334155;
        border-radius: 12px;
        padding: 18px 20px;
        margin-top: 12px;
        margin-bottom: 6px;
    }
    .alert-card-scam {
        border-left: 6px solid #EF4444;
        background: linear-gradient(180deg, #1E1318 0%, #111827 100%);
    }
    .alert-card-exfil {
        border-left: 6px solid #F59E0B;
        background: linear-gradient(180deg, #1A1710 0%, #111827 100%);
    }
    .pill-scam {
        background-color: #DC2626;
        color: #FFFFFF;
        padding: 3px 10px;
        border-radius: 999px;
        font-size: 0.78rem;
        font-weight: 800;
        display: inline-block;
        margin-right: 8px;
    }
    .pill-exfil {
        background-color: #D97706;
        color: #FFFFFF;
        padding: 3px 10px;
        border-radius: 999px;
        font-size: 0.78rem;
        font-weight: 800;
        display: inline-block;
        margin-right: 8px;
    }
    .pill-sev {
        background-color: #1E293B;
        color: #F8FAFC;
        border: 1px solid #475569;
        padding: 3px 10px;
        border-radius: 999px;
        font-size: 0.78rem;
        font-weight: 700;
        display: inline-block;
    }
    .alert-title {
        font-size: 1.18rem;
        font-weight: 800;
        color: #F8FAFC;
        margin-top: 8px;
        margin-bottom: 6px;
    }
    .alert-summary {
        font-size: 0.98rem;
        color: #E2E8F0;
        line-height: 1.55;
        margin-bottom: 12px;
    }
    .action-box {
        background-color: #0F2942;
        border: 1px solid #2563EB;
        border-left: 5px solid #38BDF8;
        border-radius: 8px;
        padding: 12px 14px;
        color: #E0F2FE;
        font-size: 0.96rem;
        line-height: 1.5;
    }
    .legend-box {
        background-color: #1E293B;
        border: 1px solid #334155;
        border-radius: 8px;
        padding: 14px 18px;
        margin-bottom: 16px;
    }
    .callout-box {
        background-color: #172554;
        border-left: 4px solid #3B82F6;
        border-radius: 6px;
        padding: 14px 18px;
        color: #DBEAFE;
        margin: 12px 0;
    }
    </style>
    """,
    unsafe_allow_html=True,
)


@st.cache_data(ttl=5)
def load_db_statistics(db_path: str = CANONICAL_DB) -> Dict[str, Any]:
    """Load summary counts from SQLite database."""
    stats: Dict[str, Any] = {
        "event_count": 0,
        "process_count": 0,
        "receiver_bytes": 0,
        "events_by_type": {},
        "processes": [],
    }
    if not db_path or not os.path.exists(db_path):
        return stats

    try:
        conn = sqlite3.connect(db_path)
        cur = conn.cursor()
        cur.execute("SELECT COUNT(*) FROM events")
        stats["event_count"] = cur.fetchone()[0]

        cur.execute("SELECT COUNT(*) FROM processes")
        stats["process_count"] = cur.fetchone()[0]

        cur.execute("SELECT type, COUNT(*) FROM events GROUP BY type")
        stats["events_by_type"] = dict(cur.fetchall())

        cur.execute(
            "SELECT proc_key, pid, name, signed, start_ts FROM processes ORDER BY start_ts DESC LIMIT 50"
        )
        stats["processes"] = [
            {"proc_key": r[0], "pid": r[1], "name": r[2], "signed": r[3], "start_ts": r[4]}
            for r in cur.fetchall()
        ]
        try:
            cur.execute("SELECT COALESCE(SUM(bytes_received), 0) FROM receiver_logs")
            stats["receiver_bytes"] = cur.fetchone()[0]
        except Exception:
            pass
        conn.close()
    except Exception as exc:
        logger.warning("Error reading DB stats: %s", exc)
    return stats


@st.cache_data(ttl=3)
def load_all_alerts(db_path: str = CANONICAL_DB) -> List[Dict[str, Any]]:
    """Load real-time alerts from SQLite only (never mixes ground_truth.csv)."""
    return load_realtime_alerts(db_path=db_path)


def _check_shield_status(db_path: str = CANONICAL_DB) -> tuple[bool, str]:
    try:
        from core.guard_service import RealtimeGuardService

        guard = RealtimeGuardService(
            db_path=db_path,
            config_path=CANONICAL_CONFIG,
            poll_sysmon=False,
            enable_toast=False,
        )
        try:
            return guard.check_sysmon_status()
        finally:
            guard.stop()
    except Exception as exc:
        return False, f"Chưa sẵn sàng ({exc})"


def build_scenario_provenance_graph(alert: Dict[str, Any]) -> nx.DiGraph:
    """Build a representative NetworkX DiGraph for the selected alert."""
    G = nx.DiGraph()
    proc_name = alert.get("proc_name", "python.exe")
    pid = alert.get("pid", "N/A")
    dest_str = alert.get("dest_str") or "Chưa ghi nhận kết nối"
    bytes_sent = int(alert.get("bytes_sent") or 0)

    p_node = f"proc:{proc_name} (PID: {pid})"
    G.add_node(p_node, type="Process", label=f"{proc_name}\nPID: {pid}")

    files = alert.get("sensitive_files") or []
    for f in files[:4]:
        f_name = os.path.basename(f) or f
        f_node = f"file:{f_name}"
        G.add_node(f_node, type="File", label=f_name, path=f)
        G.add_edge(f_node, p_node, relation="MỞ/ĐỌC TỆP")

    s_node = f"socket:{dest_str}"
    G.add_node(s_node, type="Socket", label=dest_str, bytes=bytes_sent)
    G.add_edge(p_node, s_node, relation="KẾT NỐI", bytes=bytes_sent)

    if alert.get("has_causal_flow") and files:
        primary_file = f"file:{os.path.basename(files[0]) or files[0]}"
        G.add_edge(primary_file, s_node, relation="CAUSAL_FLOW", weight=1.0)
    return G


# Header
st.markdown(
    '<div class="main-title">🛡️ PrivacyGuard — Khiên Chống Lừa Đảo & Bảo Vệ Dữ Liệu</div>',
    unsafe_allow_html=True,
)
st.markdown(
    '<div class="sub-title">Phát hiện website/tệp giả mạo, phần mềm điều khiển từ xa đáng ngờ và hành vi gửi trộm tài liệu theo thời gian thực.</div>',
    unsafe_allow_html=True,
)

tab1, tab2, tab3, tab4 = st.tabs([
    "🛡️ 1. Bảo vệ trực tiếp",
    "🗺️ 2. Sơ đồ đường đi dữ liệu",
    "🧪 3. Khoa học & Mô hình",
    "🔍 4. Chẩn đoán & Phễu bảo vệ",
])

all_alerts = load_all_alerts(CANONICAL_DB)
sysmon_ok, sysmon_desc = _check_shield_status(CANONICAL_DB)

scam_alerts = [a for a in all_alerts if a.get("category") == "ANTI_SCAM"]
exfil_alerts = [a for a in all_alerts if a.get("category") != "ANTI_SCAM"]
active_alerts = [a for a in all_alerts if a.get("status", "new") == "new"]
high_or_crit = [
    a for a in active_alerts if a.get("severity") in {"Cao", "Nghiêm trọng"}
]
med_active = [a for a in active_alerts if a.get("severity") == "Trung bình"]

# ==============================================================================
# TAB 1: BẢO VỆ TRỰC TIẾP (NO-TECH DEFAULT SCREEN)
# ==============================================================================
with tab1:
    # 1. Big Status Banner
    if high_or_crit:
        st.markdown(
            f"""
            <div class="banner-danger">
                <div class="banner-title">🚨 CẢNH BÁO NGUY CƠ LỪA ĐẢO / RÒ RỈ CAO</div>
                <div class="banner-sub">
                    Phát hiện <b>{len(high_or_crit)}</b> cảnh báo mức độ Cao / Nghiêm trọng chưa xử lý.
                    Vui lòng đọc kỹ hướng dẫn bên dưới, không mở tệp lạ và không cung cấp mã OTP.
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    elif med_active:
        st.markdown(
            f"""
            <div class="banner-warn">
                <div class="banner-title">⚠️ CẦN CHÚ Ý — PHÁT HIỆN DẤU HIỆU BẤT THƯỜNG</div>
                <div class="banner-sub">
                    Có <b>{len(med_active)}</b> dấu hiệu đáng ngờ cần bạn kiểm tra lại bên dưới.
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    else:
        st.markdown(
            """
            <div class="banner-safe">
                <div class="banner-title">✅ MÁY TÍNH ĐANG ĐƯỢC BẢO VỆ AN TOÀN</div>
                <div class="banner-sub">
                    Khiên bảo vệ đang theo dõi liên tục các dấu hiệu lừa đảo và rò rỉ dữ liệu cá nhân.
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    # 2. 3 Simple Metric Cards
    c1, c2, c3 = st.columns(3)
    with c1:
        shield_label = "ĐANG BẬT" if sysmon_ok else "CẦN QUYỀN ADMIN"
        shield_color = "#10B981" if sysmon_ok else "#F59E0B"
        st.markdown(
            f"""
            <div class="stat-card">
                <div class="stat-icon">🛡️</div>
                <div class="stat-value" style="color:{shield_color};">{shield_label}</div>
                <div class="stat-label">Trạng thái lá chắn</div>
                <div class="stat-desc">{html.escape(sysmon_desc)}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with c2:
        scam_color = "#EF4444" if scam_alerts else "#10B981"
        st.markdown(
            f"""
            <div class="stat-card">
                <div class="stat-icon">🎣</div>
                <div class="stat-value" style="color:{scam_color};">{len(scam_alerts)} cảnh báo</div>
                <div class="stat-label">Cảnh báo lừa đảo (Anti-Scam)</div>
                <div class="stat-desc">Web giả mạo, tải tệp lạ, điều khiển từ xa</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with c3:
        exfil_color = "#F59E0B" if exfil_alerts else "#10B981"
        st.markdown(
            f"""
            <div class="stat-card">
                <div class="stat-icon">🔒</div>
                <div class="stat-value" style="color:{exfil_color};">{len(exfil_alerts)} cảnh báo</div>
                <div class="stat-label">Cảnh báo rò rỉ dữ liệu</div>
                <div class="stat-desc">Ứng dụng đọc tài liệu và gửi ra mạng</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    # 3. 1-Click Action Buttons
    b1, b2, b3 = st.columns([1.1, 1.3, 1.2])
    with b1:
        if st.button("🔍 Quét ngay bây giờ", type="primary", use_container_width=True):
            from core.guard_service import RealtimeGuardService

            svc = RealtimeGuardService(
                db_path=CANONICAL_DB,
                config_path=CANONICAL_CONFIG,
                enable_toast=True,
                poll_sysmon=sysmon_ok,
            )
            try:
                svc._monitoring_since = max(0.0, svc._monitoring_since - 600.0)
                new_cnt = svc.scan_now(poll_sysmon=sysmon_ok)
            finally:
                svc.stop()
            load_all_alerts.clear()
            load_db_statistics.clear()
            st.toast(f"Đã quét xong! Phát hiện {new_cnt} cảnh báo mới.", icon="🛡️")
            st.rerun()

    with b2:
        if st.button("🧪 Chạy thử cảnh báo lừa đảo", use_container_width=True):
            created = run_safe_anti_scam_demo(
                db_path=CANONICAL_DB,
                config_path=CANONICAL_CONFIG,
                enable_toast=True,
            )
            load_all_alerts.clear()
            load_db_statistics.clear()
            st.toast(f"Đã tạo {created} cảnh báo thử nghiệm an toàn!", icon="🧪")
            st.rerun()

    with b3:
        sub_b1, sub_b2 = st.columns(2)
        with sub_b1:
            if st.button("🔄 Làm mới", use_container_width=True):
                load_all_alerts.clear()
                load_db_statistics.clear()
                st.rerun()
        with sub_b2:
            if st.button("✅ Đánh dấu đã xem", use_container_width=True):
                updated = mark_alerts_reviewed(CANONICAL_DB)
                load_all_alerts.clear()
                st.toast(f"Đã đánh dấu đã xem {updated} cảnh báo.", icon="✅")
                st.rerun()

    st.markdown("---")

    # 4. Friendly Alert Cards (Anti-Scam prioritized)
    col_head, col_filter = st.columns([1.6, 1])
    with col_head:
        st.markdown("### 📋 Danh sách cảnh báo mới nhất")
    with col_filter:
        cat_filter = st.selectbox(
            "Lọc loại cảnh báo",
            ["Tất cả", "🎣 Chống lừa đảo (Anti-Scam)", "🔒 Bảo vệ dữ liệu (Rò rỉ)"],
            label_visibility="collapsed",
        )

    display_alerts = list(all_alerts)
    if cat_filter.startswith("🎣"):
        display_alerts = [a for a in display_alerts if a.get("category") == "ANTI_SCAM"]
    elif cat_filter.startswith("🔒"):
        display_alerts = [a for a in display_alerts if a.get("category") != "ANTI_SCAM"]

    # Sort ANTI_SCAM and higher severity/timestamp first for non-tech clarity
    display_alerts.sort(
        key=lambda a: (
            1 if a.get("category") == "ANTI_SCAM" else 0,
            float(a.get("ts") or 0.0),
        ),
        reverse=True,
    )

    if not display_alerts:
        st.info(
            "Chưa có cảnh báo nào. Bạn có thể bấm **'🧪 Chạy thử cảnh báo lừa đảo'** ở trên để xem thử cách PrivacyGuard cảnh báo."
        )
    else:
        for idx, alt in enumerate(display_alerts[:20]):
            is_scam = alt.get("category") == "ANTI_SCAM"
            card_cls = "alert-card-scam" if is_scam else "alert-card-exfil"
            pill_html = (
                '<span class="pill-scam">CHỐNG LỪA ĐẢO</span>'
                if is_scam
                else '<span class="pill-exfil">BẢO VỆ DỮ LIỆU</span>'
            )
            sev = alt.get("severity", "Thấp")
            score_100 = int(round(float(alt.get("score_100") or 0.0)))
            status_tag = " · Đã xem" if alt.get("status") == "reviewed" else " · Mới"

            title_safe = html.escape(str(alt.get("user_title") or ""))
            summary_safe = html.escape(str(alt.get("user_summary") or ""))
            action_safe = html.escape(str(alt.get("recommended_action") or ""))
            ts_safe = html.escape(str(alt.get("timestamp") or ""))

            st.markdown(
                f"""
                <div class="alert-card {card_cls}">
                    <div>
                        {pill_html}
                        <span class="pill-sev">Mức độ: {html.escape(sev)} ({score_100}/100)</span>
                        <span style="color:#94A3B8; font-size:0.84rem; margin-left:8px;">🕒 {ts_safe}{status_tag}</span>
                    </div>
                    <div class="alert-title">{title_safe}</div>
                    <div class="alert-summary">{summary_safe}</div>
                    <div class="action-box">
                        <b>👉 Bạn nên làm gì ngay:</b> {action_safe}
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )

            with st.expander("Xem chi tiết kỹ thuật (dành cho chuyên gia)", expanded=False):
                t_col1, t_col2 = st.columns(2)
                with t_col1:
                    st.write(f"- **Tiến trình:** `{alt.get('proc_name')}` (PID: `{alt.get('pid')}`)")
                    st.write(f"- **Đường dẫn:** `{alt.get('exe_path') or 'Không rõ'}`")
                    st.write(f"- **Detector:** `{alt.get('detector')}` (`{alt.get('category')}`)")
                with t_col2:
                    st.write(f"- **Đích mạng:** `{alt.get('dest_str') or 'Không có'}`")
                    st.write(f"- **Dung lượng gửi:** `{alt.get('bytes_formatted')}`")
                    if alt.get("sensitive_files"):
                        st.write("- **Tệp liên quan:** " + ", ".join(f"`{f}`" for f in alt["sensitive_files"][:3]))
                if alt.get("suggested_firewall_rule"):
                    st.caption("Lệnh Windows Firewall tham khảo (chỉ chạy khi cần chặn ứng dụng):")
                    st.code(alt["suggested_firewall_rule"], language="powershell")
                st.json(alt.get("raw_evidence") or {})

# ==============================================================================
# TAB 2: SƠ ĐỒ ĐƯỜNG ĐI DỮ LIỆU (DATA FLOW MAP)
# ==============================================================================
with tab2:
    st.markdown("### 🗺️ Sơ Đồ Đường Đi Của Dữ Liệu (Data Flow Map)")
    st.caption(
        "Trực quan hóa chuỗi liên kết: Tệp cá nhân ➔ Ứng dụng trên máy ➔ Đích kết nối ngoài mạng."
    )
    st.markdown(
        """
        <div class="legend-box">
            <b>🧭 Chú giải:</b>
            🟢 <b>Nút Xanh lá:</b> Tệp của bạn &nbsp;|&nbsp;
            🟡 <b>Nút Vàng:</b> Ứng dụng &nbsp;|&nbsp;
            🔴 <b>Nút Đỏ:</b> Đích mạng / Tên miền &nbsp;|&nbsp;
            ➡️ <b style="color:#EF4444;">Đường đỏ nét đứt:</b> Luồng nhân quả
        </div>
        """,
        unsafe_allow_html=True,
    )

    if all_alerts:
        selected_idx = st.selectbox(
            "Chọn cảnh báo cần xem sơ đồ:",
            range(min(20, len(all_alerts))),
            format_func=lambda i: (
                f"#{i + 1}: [{all_alerts[i].get('category')}] "
                f"{all_alerts[i].get('user_title')} ({all_alerts[i].get('severity')})"
            ),
        )
        selected_alert = all_alerts[selected_idx]
        G = build_scenario_provenance_graph(selected_alert)

        pos: Dict[str, tuple[float, float]] = {}
        file_nodes = [n for n, d in G.nodes(data=True) if d.get("type") == "File"]
        proc_nodes = [n for n, d in G.nodes(data=True) if d.get("type") == "Process"]
        sock_nodes = [n for n, d in G.nodes(data=True) if d.get("type") == "Socket"]

        for i, n in enumerate(file_nodes):
            pos[n] = (0.0, float(i - len(file_nodes) / 2.0))
        for i, n in enumerate(proc_nodes):
            pos[n] = (1.5, float(i - len(proc_nodes) / 2.0))
        for i, n in enumerate(sock_nodes):
            pos[n] = (3.0, float(i - len(sock_nodes) / 2.0))

        edge_x, edge_y, causal_x, causal_y = [], [], [], []
        for u, v, d in G.edges(data=True):
            if u in pos and v in pos:
                x0, y0 = pos[u]
                x1, y1 = pos[v]
                if d.get("relation") == "CAUSAL_FLOW":
                    causal_x.extend([x0, x1, None])
                    causal_y.extend([y0, y1, None])
                else:
                    edge_x.extend([x0, x1, None])
                    edge_y.extend([y0, y1, None])

        edge_trace = go.Scatter(
            x=edge_x, y=edge_y, line=dict(width=2.0, color="#64748B"), hoverinfo="none", mode="lines", name="Tương tác"
        )
        causal_trace = go.Scatter(
            x=causal_x, y=causal_y, line=dict(width=4.0, color="#EF4444", dash="dash"),
            hoverinfo="none", mode="lines", name="Luồng nhân quả",
        )

        node_x, node_y, node_color, node_text, node_size, node_symbol = [], [], [], [], [], []
        for n, d in G.nodes(data=True):
            if n in pos:
                x, y = pos[n]
                node_x.append(x)
                node_y.append(y)
                ntype = d.get("type", "Process")
                if ntype == "File":
                    node_color.append("#10B981")
                    node_size.append(32)
                    node_symbol.append("circle")
                elif ntype == "Socket":
                    node_color.append("#EF4444")
                    node_size.append(34)
                    node_symbol.append("diamond")
                else:
                    node_color.append("#F59E0B")
                    node_size.append(34)
                    node_symbol.append("square")
                node_text.append(d.get("label", n))

        node_trace = go.Scatter(
            x=node_x, y=node_y, mode="markers+text", hoverinfo="text", text=node_text, textposition="top center",
            marker=dict(color=node_color, size=node_size, symbol=node_symbol, line_width=2, line_color="#0F172A"),
            name="Thành phần",
        )
        fig_graph = go.Figure(
            data=[edge_trace, causal_trace, node_trace],
            layout=go.Layout(
                title=dict(text=f"<b>{selected_alert.get('user_title', 'Sơ đồ')}</b>", font=dict(size=15, color="#F8FAFC")),
                showlegend=True,
                margin=dict(b=30, l=30, r=30, t=50),
                xaxis=dict(showgrid=False, zeroline=False, showticklabels=False, range=[-0.5, 3.5]),
                yaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
                plot_bgcolor="#0B132B",
                paper_bgcolor="#0B132B",
                font=dict(color="#F8FAFC"),
                height=460,
            ),
        )
        st.plotly_chart(fig_graph, use_container_width=True)
    else:
        st.info("Chưa có cảnh báo thời gian thực để dựng sơ đồ.")

# ==============================================================================
# TAB 3: KHOA HỌC & MÔ HÌNH (DÀNH CHO BAN GIÁM KHẢO)
# ==============================================================================
with tab3:
    st.markdown("### 🧪 Khoa Học & So Sánh Hiệu Năng Các Mô Hình (Dành Cho Ban Giám Khảo)")
    st.caption(
        "Kết quả đánh giá offline từ results/summary.csv và results/per_scenario.csv "
        "(tách biệt hoàn toàn khỏi luồng cảnh báo thời gian thực)."
    )

    summary_file = resolve_path("results/summary.csv")
    per_sc_file = resolve_path("results/per_scenario.csv")

    if os.path.exists(summary_file):
        df_summary = pd.read_csv(summary_file)
        st.dataframe(df_summary, use_container_width=True, hide_index=True)

        col_m1, col_m2 = st.columns(2)
        with col_m1:
            fig_f1 = px.bar(
                df_summary, x="detector", y="f1", color="detector",
                title="So sánh F1-Score giữa các mô hình", range_y=[0, 1.05],
            )
            st.plotly_chart(fig_f1, use_container_width=True)
        with col_m2:
            fig_rec = px.bar(
                df_summary, x="detector", y="recall", color="detector",
                title="So sánh Recall giữa các mô hình", range_y=[0, 1.05],
            )
            st.plotly_chart(fig_rec, use_container_width=True)
    else:
        st.info("Chưa tìm thấy results/summary.csv.")

    if os.path.exists(per_sc_file):
        st.markdown("#### Kết quả theo từng kịch bản thực nghiệm")
        df_per_sc = pd.read_csv(per_sc_file)
        st.dataframe(df_per_sc, use_container_width=True, hide_index=True)

# ==============================================================================
# TAB 4: CHẨN ĐOÁN & PHỄU BẢO VỆ (DIAGNOSTICS)
# ==============================================================================
with tab4:
    st.markdown("### 🔍 Chẩn Đoán Hệ Thống & Phễu Kiểm Soát Thời Gian Thực")
    from core.store import EventStore

    st_store = EventStore(db_path=CANONICAL_DB)
    try:
        cur = st_store.conn.cursor()
        cur.execute("SELECT MAX(id), COUNT(*) FROM events")
        ev_stat = cur.fetchone()
        total_ev = ev_stat[1] or 0
        watermark = st_store.get_last_scanned_event_id()
        rx_stat = st_store.get_recent_receiver_stats(seconds=180.0)

        d1, d2, d3 = st.columns(3)
        d1.metric("Sysmon Driver", "Hoạt động" if sysmon_ok else "Thiếu quyền Admin", sysmon_desc)
        d2.metric("Tổng sự kiện đã thu thập", f"{total_ev:,}", f"Watermark: {watermark}")
        d3.metric("Receiver Logs (3 phút)", f"{rx_stat['count']} kết nối", format_bytes_human(rx_stat["total_bytes"]))

        recent_stats = st_store.get_recent_scan_stats(seconds=300.0)
        if recent_stats:
            agg = {
                "windows_created": sum(s["windows_created"] for s in recent_stats),
                "ignored_process": sum(s["ignored_process"] for s in recent_stats),
                "no_causal": sum(s["no_causal"] for s in recent_stats),
                "bytes_below_min": sum(s["bytes_below_min"] for s in recent_stats),
                "no_sensitive_file": sum(s["no_sensitive_file"] for s in recent_stats),
                "score_below_threshold": sum(s["score_below_threshold"] for s in recent_stats),
                "duplicate": sum(s["duplicate"] for s in recent_stats),
                "alerts_created": sum(s["alerts_created"] for s in recent_stats),
            }
            st.table(pd.DataFrame([agg]))
        else:
            st.info("Chưa có thống kê chu kỳ quét gần đây trong DB.")
    finally:
        st_store.close()
