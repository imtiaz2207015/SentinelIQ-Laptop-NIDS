import io
import os
from datetime import datetime, timedelta, timezone
from functools import wraps
from xml.sax.saxutils import escape
from zoneinfo import ZoneInfo

import jwt
import psycopg2
import psycopg2.extras
from flask import Flask, request, jsonify, g, send_file
from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT, TA_RIGHT, TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    KeepTogether,
    PageBreak,
)
from reportlab.graphics.shapes import Drawing, Rect, String, Line

app = Flask(__name__)
DSN = os.environ["DATABASE_URL"]
SECRET = os.environ["JWT_SECRET"]
SENSOR_TZ = os.environ.get("SENSOR_TZ", "Asia/Dhaka")
FMT = "%Y-%m-%d %H:%M:%S"

# Palette (clean, print-friendly SentinelIQ executive theme)
C_NAVY = colors.HexColor("#0f172a")
C_SLATE = colors.HexColor("#334155")
C_MUTED = colors.HexColor("#64748b")
C_BORDER = colors.HexColor("#e2e8f0")
C_ZEBRA = colors.HexColor("#f8fafc")
C_CARD_BG = colors.HexColor("#f8fafc")
C_ACCENT = colors.HexColor("#10b981")
C_CRIT = colors.HexColor("#dc2626")
C_HIGH = colors.HexColor("#ea580c")
C_MED = colors.HexColor("#d97706")
C_LOW = colors.HexColor("#0284c7")


# Same rules as severity() in the frontend utils.js
def sev(t):
    t = (t or "").lower()
    if (
        "dos" in t
        or "syn" in t
        or "malware" in t
        or "trojan" in t
        or "web attack" in t
        or "exploit" in t
    ):
        return "Critical"
    if "brute" in t or "udp" in t or "icmp" in t:
        return "High"
    return "Medium"


def sev_color(level):
    return {
        "Critical": C_CRIT,
        "High": C_HIGH,
        "Medium": C_MED,
        "Low": C_LOW,
    }.get(level, C_SLATE)


def db():
    if "db" not in g:
        g.db = psycopg2.connect(DSN, cursor_factory=psycopg2.extras.RealDictCursor)
    return g.db


def query(sql, params=()):
    cur = db().cursor()
    cur.execute(sql, params)
    return cur


@app.teardown_appcontext
def close_db(_):
    con = g.pop("db", None)
    if con:
        con.close()


def auth_required(*roles):
    def deco(fn):
        @wraps(fn)
        def wrap(*a, **kw):
            h = request.headers.get("Authorization", "")
            if not h.startswith("Bearer "):
                return jsonify(error="Unauthorized"), 401
            try:
                u = jwt.decode(h[7:], SECRET, algorithms=["HS256"])
            except jwt.PyJWTError:
                return jsonify(error="Invalid or expired token"), 401
            if roles and u["role"] not in roles:
                return jsonify(error="Forbidden"), 403
            g.user = u
            return fn(*a, **kw)

        return wrap

    return deco


def hours_arg():
    try:
        return max(1, min(int(request.args.get("hours", 24)), 720))
    except ValueError:
        return 24


def format_period_label(hours):
    if hours == 1:
        return "Last 1 hour"
    if hours < 24:
        return f"Last {hours} hours"
    if hours == 24:
        return "Last 24 hours"
    days = round(hours / 24)
    return f"Last {days} days"


def format_alert_time(raw):
    """Convert stored ISO UTC ('...Z') or naive sensor time to readable local time."""
    if not raw:
        return "—"
    s = str(raw).strip()
    tz = ZoneInfo(SENSOR_TZ)
    dt = None
    try:
        if s.endswith("Z"):
            dt = datetime.fromisoformat(s[:-1]).replace(tzinfo=timezone.utc).astimezone(tz)
        elif "T" in s:
            parsed = datetime.fromisoformat(s)
            dt = parsed.astimezone(tz) if parsed.tzinfo else parsed.replace(tzinfo=tz)
        else:
            dt = datetime.strptime(s[:19], FMT).replace(tzinfo=tz)
    except Exception:
        return s[:16]
    return dt.strftime("%b %d, %I:%M %p").replace(" 0", " ")


def collect(hours, owner_user_id):
    """Stats for the last N hours for the caller's sensor only, counted back from NOW in the sensor's timezone."""
    blen = 16 if hours <= 1 else 13 if hours <= 24 else 10
    bucket = {16: "minute", 13: "hour", 10: "day"}[blen]
    end = datetime.now(ZoneInfo(SENSOR_TZ)).replace(tzinfo=None)
    m = end.strftime(FMT)
    start = (end - timedelta(hours=hours)).strftime(FMT)
    p = (owner_user_id, start)
    by_type = {
        r["type"]: r["n"]
        for r in query(
            "SELECT type, COUNT(*) AS n FROM alerts WHERE owner_user_id = %s AND time >= %s GROUP BY type ORDER BY n DESC",
            p,
        )
    }
    by_sev = {}
    for t, n in by_type.items():
        by_sev[sev(t)] = by_sev.get(sev(t), 0) + n
    sources = [
        [r["src"], r["n"]]
        for r in query(
            "SELECT src, COUNT(*) AS n FROM alerts WHERE owner_user_id = %s AND time >= %s GROUP BY src ORDER BY n DESC LIMIT 5",
            p,
        )
    ]
    top_ports = [
        [r["dport"], r["n"]]
        for r in query(
            "SELECT dport, COUNT(*) AS n FROM alerts WHERE owner_user_id = %s AND time >= %s AND dport NOT IN ('-','','any') "
            "GROUP BY dport ORDER BY n DESC LIMIT 5",
            p,
        )
    ]
    top_targets = [
        [r["dst"], r["n"]]
        for r in query(
            "SELECT dst, COUNT(*) AS n FROM alerts WHERE owner_user_id = %s AND time >= %s AND dst NOT IN ('-','') "
            "GROUP BY dst ORDER BY n DESC LIMIT 5",
            p,
        )
    ]
    u = query(
        "SELECT COUNT(DISTINCT src) AS s, COUNT(DISTINCT NULLIF(NULLIF(dst,'-'),'')) AS t "
        "FROM alerts WHERE owner_user_id = %s AND time >= %s",
        p,
    ).fetchone()
    timeline = [
        {"hour": r["h"], "count": r["n"]}
        for r in query(
            "SELECT SUBSTRING(time,1,%s) AS h, COUNT(*) AS n FROM alerts WHERE owner_user_id = %s AND time >= %s GROUP BY h ORDER BY h",
            (blen, owner_user_id, start),
        )
    ]
    recent = [
        dict(r)
        for r in query(
            "SELECT id, time, type, src, dst, dport FROM alerts WHERE owner_user_id = %s AND time >= %s ORDER BY id DESC LIMIT 15",
            p,
        )
    ]
    return dict(
        hours=hours,
        range={"from": start, "to": m},
        bucket=bucket,
        total=sum(by_type.values()),
        by_type=by_type,
        by_severity=by_sev,
        sources=sources,
        top_ports=top_ports,
        top_targets=top_targets,
        unique_sources=u["s"],
        unique_targets=u["t"],
        timeline=timeline,
        recent=recent,
    )


@app.get("/summary")
@auth_required()
def summary():
    return jsonify(collect(hours_arg(), int(g.user["sub"])))


def _styles():
    return {
        "h2": ParagraphStyle(
            "SecHead",
            fontName="Helvetica-Bold",
            fontSize=12,
            leading=16,
            textColor=C_NAVY,
            spaceBefore=12,
            spaceAfter=6,
        ),
        "body": ParagraphStyle(
            "Body",
            fontName="Helvetica",
            fontSize=9,
            leading=13,
            textColor=C_SLATE,
        ),
        "cell": ParagraphStyle(
            "Cell",
            fontName="Helvetica",
            fontSize=8.5,
            leading=11.5,
            textColor=C_NAVY,
        ),
        "cell_mono": ParagraphStyle(
            "CellMono",
            fontName="Courier",
            fontSize=8.2,
            leading=11.5,
            textColor=C_NAVY,
        ),
        "cell_right": ParagraphStyle(
            "CellRight",
            fontName="Helvetica",
            fontSize=8.5,
            leading=11.5,
            textColor=C_SLATE,
            alignment=TA_RIGHT,
        ),
        "th": ParagraphStyle(
            "TH",
            fontName="Helvetica-Bold",
            fontSize=8,
            leading=10,
            textColor=colors.white,
        ),
        "th_right": ParagraphStyle(
            "THRight",
            fontName="Helvetica-Bold",
            fontSize=8,
            leading=10,
            textColor=colors.white,
            alignment=TA_RIGHT,
        ),
        "kpi_label": ParagraphStyle(
            "KpiLabel",
            fontName="Helvetica-Bold",
            fontSize=7.2,
            leading=9.5,
            textColor=C_MUTED,
        ),
        "kpi_val": ParagraphStyle(
            "KpiVal",
            fontName="Helvetica-Bold",
            fontSize=18,
            leading=22,
            textColor=C_NAVY,
        ),
    }


def _styled_table(rows, col_widths, right_cols=()):
    t = Table(rows, colWidths=col_widths, repeatRows=1)
    cmds = [
        ("BACKGROUND", (0, 0), (-1, 0), C_NAVY),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, C_ZEBRA]),
        ("LINEBELOW", (0, 0), (-1, 0), 1.0, C_NAVY),
        ("LINEBELOW", (0, 1), (-1, -1), 0.4, C_BORDER),
        ("BOX", (0, 0), (-1, -1), 0.5, C_BORDER),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, 0), 7),
        ("BOTTOMPADDING", (0, 0), (-1, 0), 7),
        ("TOPPADDING", (0, 1), (-1, -1), 5.5),
        ("BOTTOMPADDING", (0, 1), (-1, -1), 5.5),
        ("LEFTPADDING", (0, 0), (-1, -1), 7),
        ("RIGHTPADDING", (0, 0), (-1, -1), 7),
    ]
    for col in right_cols:
        cmds.append(("ALIGN", (col, 0), (col, -1), "RIGHT"))
    t.setStyle(TableStyle(cmds))
    return t


def _horizontal_bar_chart(by_type, total, width=504):
    """Clean horizontal bar chart with zero label overlap, colored by severity."""
    items = list(by_type.items())[:8]
    if not items:
        return Spacer(1, 1)

    row_h = 22
    pad_top = 12
    pad_bot = 14
    height = pad_top + pad_bot + len(items) * row_h

    label_w = 175
    count_w = 56
    bar_x = label_w + 8
    max_bar_w = width - bar_x - count_w - 8
    max_val = max(n for _, n in items) or 1

    dr = Drawing(width, height)
    # Subtle card container background
    dr.add(
        Rect(
            0,
            0,
            width,
            height,
            rx=4,
            ry=4,
            fillColor=C_CARD_BG,
            strokeColor=C_BORDER,
            strokeWidth=0.6,
        )
    )
    # Vertical axis baseline
    dr.add(
        Line(
            bar_x,
            pad_bot - 2,
            bar_x,
            height - pad_top + 2,
            strokeColor=C_BORDER,
            strokeWidth=0.8,
        )
    )

    for idx, (label, count) in enumerate(items):
        y_center = height - pad_top - (idx + 0.5) * row_h
        clean_label = str(label or "Unknown").strip()
        if len(clean_label) > 30:
            clean_label = clean_label[:29].rstrip() + "…"

        dr.add(
            String(
                label_w,
                y_center - 3,
                clean_label,
                fontName="Helvetica",
                fontSize=8.2,
                fillColor=C_NAVY,
                textAnchor="end",
            )
        )

        bw = max(4, (count / max_val) * max_bar_w)
        bar_h = 11
        col = sev_color(sev(label))
        dr.add(
            Rect(
                bar_x,
                y_center - bar_h / 2,
                bw,
                bar_h,
                rx=2.5,
                ry=2.5,
                fillColor=col,
                strokeColor=None,
                strokeWidth=0,
            )
        )

        pct = (count / total * 100.0) if total else 0.0
        dr.add(
            String(
                bar_x + bw + 6,
                y_center - 3,
                f"{count} ({pct:.0f}%)",
                fontName="Helvetica-Bold",
                fontSize=7.8,
                fillColor=C_SLATE,
                textAnchor="start",
            )
        )

    return dr


def _kpi_band(d, styles, total_width):
    crit = d["by_severity"].get("Critical", 0)
    high = d["by_severity"].get("High", 0)
    cards = [
        ("TOTAL ALERTS", str(d["total"]), C_NAVY),
        ("CRITICAL", str(crit), C_CRIT if crit else C_SLATE),
        ("HIGH", str(high), C_HIGH if high else C_SLATE),
        ("UNIQUE ATTACKERS", str(d["unique_sources"]), C_NAVY),
    ]
    gap = 8
    card_w = (total_width - gap * 3) / 4.0
    cells = []
    col_widths = []
    for i, (lbl, val, col) in enumerate(cards):
        val_style = ParagraphStyle(
            f"KpiVal{i}", parent=styles["kpi_val"], textColor=col
        )
        inner = Table(
            [[Paragraph(lbl, styles["kpi_label"])], [Paragraph(val, val_style)]],
            colWidths=[card_w - 14],
        )
        inner.setStyle(
            TableStyle(
                [
                    ("LEFTPADDING", (0, 0), (-1, -1), 0),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                    ("TOPPADDING", (0, 0), (-1, -1), 0),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 1),
                ]
            )
        )
        cells.append(inner)
        col_widths.append(card_w)
        if i < len(cards) - 1:
            cells.append("")
            col_widths.append(gap)

    t = Table([cells], colWidths=col_widths)
    ts = [
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
        ("LEFTPADDING", (0, 0), (-1, -1), 7),
        ("RIGHTPADDING", (0, 0), (-1, -1), 7),
    ]
    for i in range(4):
        c_idx = i * 2
        ts.append(("BACKGROUND", (c_idx, 0), (c_idx, 0), C_CARD_BG))
        ts.append(("BOX", (c_idx, 0), (c_idx, 0), 0.6, C_BORDER))
        ts.append(("LINEABOVE", (c_idx, 0), (c_idx, 0), 2.2, cards[i][2]))
    t.setStyle(TableStyle(ts))
    return t


def _header_banner(username, d, total_width):
    tz = ZoneInfo(SENSOR_TZ)
    now_local = datetime.now(tz)
    gen_str = now_local.strftime("%b %d, %Y · %I:%M %p").replace(" 0", " ")
    tz_abbr = now_local.strftime("%Z")

    def _short_date(s):
        try:
            return datetime.strptime(s[:19], FMT).strftime("%b %d, %Y").replace(" 0", " ")
        except Exception:
            return s[:10]

    period_label = format_period_label(d["hours"])
    range_str = f"{_short_date(d['range']['from'])} – {_short_date(d['range']['to'])}"

    title_style = ParagraphStyle(
        "BannerTitle",
        fontName="Helvetica-Bold",
        fontSize=17,
        leading=21,
        textColor=colors.white,
    )
    sub_style = ParagraphStyle(
        "BannerSub",
        fontName="Helvetica",
        fontSize=8.8,
        leading=12,
        textColor=colors.HexColor("#94a3b8"),
    )
    meta_style = ParagraphStyle(
        "BannerMeta",
        fontName="Helvetica",
        fontSize=8.2,
        leading=12,
        textColor=colors.HexColor("#cbd5e1"),
        alignment=TA_RIGHT,
    )

    left_col = [
        Paragraph("SentinelIQ", title_style),
        Paragraph("Network Intrusion Detection · Security Report", sub_style),
    ]
    right_col = [
        Paragraph(f"<b>{escape(period_label)}</b> ({escape(range_str)})", meta_style),
        Paragraph(f"Generated {escape(gen_str)} ({escape(tz_abbr)})", meta_style),
        Paragraph(f"Prepared for {escape(str(username))}", meta_style),
    ]

    t = Table([[left_col, right_col]], colWidths=[total_width * 0.54, total_width * 0.46])
    t.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), C_NAVY),
                ("LINEABOVE", (0, 0), (-1, 0), 3.0, C_ACCENT),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("TOPPADDING", (0, 0), (-1, -1), 13),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 13),
                ("LEFTPADDING", (0, 0), (0, 0), 14),
                ("RIGHTPADDING", (1, 0), (1, 0), 14),
            ]
        )
    )
    return t


def _draw_footer(canvas, doc):
    canvas.saveState()
    w, _ = A4
    y = 1.15 * cm
    canvas.setStrokeColor(C_BORDER)
    canvas.setLineWidth(0.6)
    canvas.line(doc.leftMargin, y + 10, w - doc.rightMargin, y + 10)
    canvas.setFont("Helvetica", 7.8)
    canvas.setFillColor(C_MUTED)
    canvas.drawString(doc.leftMargin, y, "SentinelIQ Security Report")
    canvas.drawRightString(w - doc.rightMargin, y, f"Page {doc.page}")
    canvas.restoreState()


@app.get("/report.pdf")
@auth_required()
def report_pdf():
    d = collect(hours_arg(), int(g.user["sub"]))
    buf = io.BytesIO()
    margin_x = 1.6 * cm
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=margin_x,
        rightMargin=margin_x,
        topMargin=1.5 * cm,
        bottomMargin=1.9 * cm,
        title="SentinelIQ Security Report",
    )
    W = A4[0] - 2 * margin_x  # ~504 pt
    st = _styles()

    el = [
        _header_banner(g.user.get("username", "User"), d, W),
        Spacer(1, 12),
        _kpi_band(d, st, W),
        Spacer(1, 6),
    ]

    if not d["total"]:
        el.append(Spacer(1, 10))
        el.append(
            Paragraph(
                "No intrusion alerts were recorded during this reporting window. Your monitored network remained quiet.",
                st["body"],
            )
        )
    else:
        # 1. Alerts by Attack Type (Chart + Table)
        el.append(Paragraph("Alerts by Attack Type", st["h2"]))
        el.append(_horizontal_bar_chart(d["by_type"], d["total"], width=W))
        el.append(Spacer(1, 8))

        type_rows = [
            [
                Paragraph("Attack Type", st["th"]),
                Paragraph("Severity", st["th"]),
                Paragraph("Count", st["th_right"]),
                Paragraph("Share", st["th_right"]),
            ]
        ]
        for t_name, cnt in d["by_type"].items():
            lvl = sev(t_name)
            pct = (cnt / d["total"] * 100.0) if d["total"] else 0.0
            sev_p = Paragraph(
                f'<font color="{sev_color(lvl).hexval()}"><b>{lvl}</b></font>',
                st["cell"],
            )
            type_rows.append(
                [
                    Paragraph(escape(str(t_name)), st["cell"]),
                    sev_p,
                    Paragraph(str(cnt), st["cell_right"]),
                    Paragraph(f"{pct:.1f}%", st["cell_right"]),
                ]
            )
        el.append(
            _styled_table(
                type_rows,
                col_widths=[W * 0.60, W * 0.16, W * 0.12, W * 0.12],
                right_cols=(2, 3),
            )
        )

        # 2. Side-by-side: Top Source IPs & Most Targeted Ports
        el.append(Spacer(1, 8))
        half_w = (W - 14) / 2.0

        src_rows = [
            [
                Paragraph("Source IP", st["th"]),
                Paragraph("Alerts", st["th_right"]),
                Paragraph("Share", st["th_right"]),
            ]
        ]
        for ip, cnt in d["sources"]:
            pct = (cnt / d["total"] * 100.0) if d["total"] else 0.0
            src_rows.append(
                [
                    Paragraph(escape(str(ip or "—")), st["cell_mono"]),
                    Paragraph(str(cnt), st["cell_right"]),
                    Paragraph(f"{pct:.0f}%", st["cell_right"]),
                ]
            )
        src_tbl = _styled_table(
            src_rows,
            col_widths=[half_w * 0.56, half_w * 0.22, half_w * 0.22],
            right_cols=(1, 2),
        )

        if d["top_ports"]:
            port_rows = [
                [
                    Paragraph("Target Port", st["th"]),
                    Paragraph("Alerts", st["th_right"]),
                    Paragraph("Share", st["th_right"]),
                ]
            ]
            port_sum = sum(cnt for _, cnt in d["top_ports"]) or 1
            for port, cnt in d["top_ports"]:
                pct = cnt / port_sum * 100.0
                port_rows.append(
                    [
                        Paragraph(f"Port {escape(str(port))}", st["cell_mono"]),
                        Paragraph(str(cnt), st["cell_right"]),
                        Paragraph(f"{pct:.0f}%", st["cell_right"]),
                    ]
                )
            port_tbl = _styled_table(
                port_rows,
                col_widths=[half_w * 0.56, half_w * 0.22, half_w * 0.22],
                right_cols=(1, 2),
            )
        else:
            port_tbl = Paragraph("No specific destination ports recorded.", st["body"])

        side_by_side = Table(
            [
                [
                    Paragraph("Top Source IPs", st["h2"]),
                    "",
                    Paragraph("Most Targeted Ports", st["h2"]),
                ],
                [src_tbl, "", port_tbl],
            ],
            colWidths=[half_w, 14, half_w],
        )
        side_by_side.setStyle(
            TableStyle(
                [
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 0),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                    ("TOPPADDING", (0, 0), (-1, -1), 0),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
                ]
            )
        )
        el.append(KeepTogether([side_by_side]))

        # 3. Recent Alerts (clean full-width table, starts on new page to avoid orphan split)
        if d["recent"]:
            el.append(PageBreak())
            el.append(Paragraph("Most Recent Alerts", st["h2"]))
            rec_rows = [
                [
                    Paragraph("ID", st["th"]),
                    Paragraph("Time", st["th"]),
                    Paragraph("Severity", st["th"]),
                    Paragraph("Attack Type", st["th"]),
                    Paragraph("Source IP", st["th"]),
                ]
            ]
            for r in d["recent"]:
                lvl = sev(r["type"])
                rec_rows.append(
                    [
                        Paragraph(f"#{r['id']}", st["cell_mono"]),
                        Paragraph(escape(format_alert_time(r["time"])), st["cell"]),
                        Paragraph(
                            f'<font color="{sev_color(lvl).hexval()}"><b>{lvl}</b></font>',
                            st["cell"],
                        ),
                        Paragraph(escape(str(r["type"] or "—")), st["cell"]),
                        Paragraph(escape(str(r["src"] or "—")), st["cell_mono"]),
                    ]
                )
            el.append(
                _styled_table(
                    rec_rows,
                    col_widths=[W * 0.09, W * 0.21, W * 0.13, W * 0.35, W * 0.22],
                )
            )

    doc.build(el, onFirstPage=_draw_footer, onLaterPages=_draw_footer)
    buf.seek(0)
    return send_file(
        buf,
        mimetype="application/pdf",
        as_attachment=True,
        download_name="sentineliq-report.pdf",
    )
