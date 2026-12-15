"""
Generate classic IEEE academic-style System Architecture Diagram
(`research/paper/figures/fig0_architecture.{pdf,png}`) styled like a
clean draw.io / TikZ / Visio publication diagram (Times New Roman serif,
restrained grayscale + muted navy palette, crisp orthogonal arrows).
"""

from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, Rectangle, FancyArrowPatch

OUT_DIR = Path(__file__).resolve().parent / "paper" / "figures"

plt.rcParams.update({
    "font.family": "serif",
    "font.serif": ["Times New Roman", "DejaVu Serif"],
    "mathtext.fontset": "stix",
})


def box(ax, x, y, w, h, title, sub="", fc="#FFFFFF", ec="#1A1A1A", lw=0.95, title_sz=8.2, sub_sz=7.0, bold=True):
    rect = Rectangle((x, y), w, h, facecolor=fc, edgecolor=ec, linewidth=lw, zorder=3)
    ax.add_patch(rect)
    if sub:
        ax.text(x + w / 2, y + h * 0.65, title, ha="center", va="center",
                fontsize=title_sz, fontweight="bold" if bold else "normal", color="#111111", zorder=4)
        ax.text(x + w / 2, y + h * 0.27, sub, ha="center", va="center",
                fontsize=sub_sz, color="#333333", zorder=4)
    else:
        ax.text(x + w / 2, y + h / 2, title, ha="center", va="center",
                fontsize=title_sz, fontweight="bold" if bold else "normal", color="#111111", zorder=4)


def arrow(ax, x1, y1, x2, y2, ls="-", lw=0.95, color="#1A1A1A", label="", lx=None, ly=None):
    arr = FancyArrowPatch(
        (x1, y1), (x2, y2),
        arrowstyle="-|>,head_length=4.5,head_width=2.6",
        color=color, linestyle=ls, linewidth=lw, zorder=5
    )
    ax.add_patch(arr)
    if label:
        tx = (x1 + x2) / 2 if lx is None else lx
        ty = (y1 + y2) / 2 if ly is None else ly
        ax.text(tx, ty, label, ha="center", va="center", fontsize=7.0, style="italic",
                color=color, bbox=dict(boxstyle="square,pad=0.12", fc="white", ec="none"), zorder=6)


def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    fig, ax = plt.subplots(figsize=(8.0, 3.45), dpi=300)
    ax.set_xlim(0, 10.0)
    ax.set_ylim(0, 4.45)
    ax.axis("off")

    # Subtle academic stage containers (thin dashed gray, white/very-light-gray fill)
    for x, w, lbl in [
        (0.10, 3.10, "(a) Windows 11 Host Sensor"),
        (3.52, 3.36, "(b) SHAP-Grounded Verification Pipeline"),
        (7.20, 2.70, "(c) Enforcement & Operator UI"),
    ]:
        z = Rectangle((x, 0.15), w, 4.15, facecolor="#FAFAFA", edgecolor="#666666",
                      linewidth=0.85, linestyle="--", zorder=1)
        ax.add_patch(z)
        ax.text(x + w / 2, 4.12, lbl, ha="center", va="center",
                fontsize=8.3, fontweight="bold", color="#1F3A5F", zorder=2)

    # Stage (a): Host Sensor
    box(ax, 0.28, 3.16, 2.74, 0.68, "Live Packet Capture (Scapy/Npcap)",
        "QUIC/WebRTC, Cloud-DNS & 30s DHCP Filter", fc="#FFFFFF")
    box(ax, 0.28, 2.14, 1.29, 0.72, "23-Feature RF", "Flow ML (45.9 ms)", fc="#EDF2F7", title_sz=7.8)
    box(ax, 1.73, 2.14, 1.29, 0.72, "7 Rule Engines", "ARP, DNS, Scan, Floods", fc="#EDF2F7", title_sz=7.8)
    box(ax, 0.28, 1.14, 2.74, 0.68, "OS Process Attribution (psutil)",
        "Executable (.exe), PID & TreeSHAP Top-k", fc="#FFFFFF")
    box(ax, 0.28, 0.30, 2.74, 0.56, "PostgreSQL 16 & GeoIP Intel",
        "Alerts, Heartbeats, Trusted Allowlist", fc="#F3F4F6", title_sz=7.8)

    # Stage (b): Verification Pipeline
    box(ax, 3.72, 3.16, 2.96, 0.68, "1. Prompt Sanitizer",
        "Strips role overrides & DNS injection payloads", fc="#FFFFFF")
    box(ax, 3.72, 2.16, 2.96, 0.68, "2. External LLM Triage API",
        "Llama-3.1-8B / GPT-OSS-20B / Claude-4.5", fc="#F3F4F6")
    box(ax, 3.72, 1.10, 2.96, 0.74, "3. Faithfulness Verifier (Alg. 1)",
        "Entity Grounding, SHAP Polarity & Safety Gate\n(0.36 ms median, F >= 0.78)",
        fc="#E6EEF8", ec="#1F3A5F", lw=1.35)
    box(ax, 3.72, 0.30, 2.96, 0.52, "Deterministic Verified Playbook",
        "Fallback on hallucination or injection", fc="#F5F5F5", ec="#555555", lw=0.9, title_sz=7.8)

    # Stage (c): Enforcement & UI
    box(ax, 7.38, 3.04, 2.34, 0.80, "Windows Firewall Enforcer",
        "netsh advfirewall\n(Host & Gateway Lockout Guard)", fc="#EDF2F7", title_sz=7.9)
    box(ax, 7.38, 1.72, 2.34, 0.84, "Web Dashboard & Tray",
        "Alerts, Live Apps, SHAP Plots,\nLive Copilot & PDF Analytics", fc="#FFFFFF", title_sz=7.9)
    box(ax, 7.38, 0.36, 2.34, 0.80, "Notification Channels",
        "Rate-Limited Email &\nDiscord / Slack / Telegram", fc="#FFFFFF", title_sz=7.9)

    # Arrows inside (a)
    arrow(ax, 0.92, 3.16, 0.92, 2.86)
    arrow(ax, 2.37, 3.16, 2.37, 2.86)
    arrow(ax, 0.92, 2.14, 1.20, 1.82)
    arrow(ax, 2.37, 2.14, 2.10, 1.82)
    arrow(ax, 1.65, 1.14, 1.65, 0.86)

    # Orthogonal route (a) -> (b)
    ax.plot([3.02, 3.36, 3.36], [1.48, 1.48, 3.50], color="#1A1A1A", lw=0.95, zorder=4)
    arrow(ax, 3.36, 3.50, 3.72, 3.50)
    ax.text(3.36, 2.52, "Alert +\nSHAP", ha="center", va="center", fontsize=6.8, style="italic",
            bbox=dict(boxstyle="square,pad=0.1", fc="white", ec="none"), zorder=6)

    # Arrows inside (b)
    arrow(ax, 5.20, 3.16, 5.20, 2.84)
    arrow(ax, 5.20, 2.16, 5.20, 1.84)
    arrow(ax, 5.20, 1.10, 5.20, 0.82, ls="--", label="Fail", lx=5.48, ly=0.96)

    # Orthogonal routes (b) -> (c)
    ax.plot([6.68, 7.04, 7.04], [1.47, 1.47, 2.24], color="#1A1A1A", lw=0.95, zorder=4)
    arrow(ax, 7.04, 2.24, 7.38, 2.24)
    ax.text(7.04, 1.88, "Pass", ha="center", va="center", fontsize=6.8, style="italic",
            bbox=dict(boxstyle="square,pad=0.1", fc="white", ec="none"), zorder=6)

    ax.plot([6.68, 7.04, 7.04], [0.56, 0.56, 1.98], color="#555555", lw=0.9, ls="--", zorder=4)
    arrow(ax, 7.04, 1.98, 7.38, 1.98, ls="--", color="#555555")

    # Arrows inside (c)
    arrow(ax, 8.55, 2.56, 8.55, 3.04, label="Block", lx=8.92, ly=2.80)
    arrow(ax, 8.55, 1.72, 8.55, 1.16)

    plt.tight_layout(pad=0.15)
    pdf_path = OUT_DIR / "fig0_architecture.pdf"
    png_path = OUT_DIR / "fig0_architecture.png"
    fig.savefig(pdf_path, bbox_inches="tight")
    fig.savefig(png_path, dpi=300, bbox_inches="tight")
    plt.close(fig)
    print(f"[ok] Wrote classic IEEE architecture diagram: {pdf_path} & {png_path}")


if __name__ == "__main__":
    main()
