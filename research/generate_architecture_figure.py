"""
Generate publication-grade Vector PDF & 300-DPI PNG System Architecture Diagram
for SentinelIQ IEEE Paper (`research/paper/figures/fig0_architecture.{pdf,png}`).
"""

from pathlib import Path
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch

OUT_DIR = Path(__file__).resolve().parent / "paper" / "figures"


def draw_box(ax, x, y, w, h, title, subtitle="", fc="#F8FAFC", ec="#1E293B", title_color="#0F172A", lw=1.2, fontsize=7.1):
    box = FancyBboxPatch(
        (x, y), w, h,
        boxstyle="round,pad=0.02,rounding_size=0.06",
        facecolor=fc, edgecolor=ec, linewidth=lw, zorder=3
    )
    ax.add_patch(box)
    if subtitle:
        ax.text(
            x + w / 2, y + h * 0.66, title,
            ha="center", va="center", fontsize=fontsize, fontweight="bold",
            color=title_color, family="sans-serif", zorder=4
        )
        ax.text(
            x + w / 2, y + h * 0.28, subtitle,
            ha="center", va="center", fontsize=fontsize - 1.2,
            color="#334155", family="sans-serif", zorder=4
        )
    else:
        ax.text(
            x + w / 2, y + h / 2, title,
            ha="center", va="center", fontsize=fontsize, fontweight="bold",
            color=title_color, family="sans-serif", zorder=4
        )


def draw_arrow(ax, x1, y1, x2, y2, color="#334155", ls="-", lw=1.3, label="", lx=None, ly=None, rad=0.0):
    arrow = FancyArrowPatch(
        (x1, y1), (x2, y2),
        arrowstyle="-|>,head_length=5,head_width=3",
        connectionstyle=f"arc3,rad={rad}",
        color=color, linestyle=ls, linewidth=lw, zorder=5
    )
    ax.add_patch(arrow)
    if label:
        tx = (x1 + x2) / 2 if lx is None else lx
        ty = (y1 + y2) / 2 if ly is None else ly
        ax.text(
            tx, ty, label, ha="center", va="center", fontsize=7.0,
            color=color, fontweight="bold", family="sans-serif",
            bbox=dict(boxstyle="round,pad=0.15", fc="white", ec="none", alpha=0.9),
            zorder=6
        )


def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    fig, ax = plt.subplots(figsize=(8.2, 3.65), dpi=300)
    ax.set_xlim(0, 10.0)
    ax.set_ylim(0, 4.65)
    ax.axis("off")

    # Background Zone 1: Windows Host Sensor (Left)
    z1 = FancyBboxPatch((0.1, 0.2), 3.15, 4.25, boxstyle="round,pad=0.02,rounding_size=0.1",
                         fc="#EFF6FF", ec="#3B82F6", lw=1.1, ls="--", zorder=1)
    ax.add_patch(z1)
    ax.text(1.675, 4.27, "Windows 11 Host (SYSTEM Service)", ha="center", va="center",
            fontsize=7.6, fontweight="bold", color="#1D4ED8", zorder=2)

    # Background Zone 2: Faithfulness-Verified LLM Triage (Center)
    z2 = FancyBboxPatch((3.50, 0.2), 3.55, 4.25, boxstyle="round,pad=0.02,rounding_size=0.1",
                         fc="#ECFDF5", ec="#059669", lw=1.1, ls="--", zorder=1)
    ax.add_patch(z2)
    ax.text(5.275, 4.27, "SHAP-Grounded Triage & Defense", ha="center", va="center",
            fontsize=7.6, fontweight="bold", color="#047857", zorder=2)

    # Background Zone 3: Closed-Loop Enforcement & UI (Right)
    z3 = FancyBboxPatch((7.30, 0.2), 2.60, 4.25, boxstyle="round,pad=0.02,rounding_size=0.1",
                         fc="#FFF7ED", ec="#EA580C", lw=1.1, ls="--", zorder=1)
    ax.add_patch(z3)
    ax.text(8.60, 4.27, "Closed-Loop Action & UI", ha="center", va="center",
            fontsize=7.6, fontweight="bold", color="#C2410C", zorder=2)

    # Zone 1 boxes
    draw_box(ax, 0.28, 3.28, 2.79, 0.72, "Live Packet Capture (Scapy/Npcap)",
             "QUIC/WebRTC + Cloud-DNS + 30s DHCP Filter", fc="#FFFFFF", ec="#2563EB")
    draw_box(ax, 0.28, 2.22, 1.32, 0.78, "23-Feat RF",
             "Flow ML\n(45.9 ms)", fc="#DBEAFE", ec="#1D4ED8", fontsize=6.9)
    draw_box(ax, 1.75, 2.22, 1.32, 0.78, "7 Rule Engines",
             "ARP, DNS, Scan,\nBrute, Floods", fc="#DBEAFE", ec="#1D4ED8", fontsize=6.9)
    draw_box(ax, 0.28, 1.18, 2.79, 0.72, "OS Process Mapper (psutil)",
             "Executable (.exe) + PID + TreeSHAP Top-k", fc="#FFFFFF", ec="#2563EB")
    draw_box(ax, 0.28, 0.36, 2.79, 0.56, "PostgreSQL 16 + GeoIP Intel",
             "Alerts, Sensor Heartbeats, Trusted IPs", fc="#F1F5F9", ec="#64748B", fontsize=6.8)

    # Zone 2 boxes
    draw_box(ax, 3.70, 3.28, 3.15, 0.72, "1. Prompt Sanitizer (Regex + Strip)",
             "Neutralizes role overrides, DNS injections", fc="#FFFFFF", ec="#059669")
    draw_box(ax, 3.70, 2.22, 3.15, 0.72, "2. External LLM Triage API",
             "Llama-3.1-8B (Groq) / Claude Haiku-4.5", fc="#FEF9C3", ec="#CA8A04")
    draw_box(ax, 3.70, 1.10, 3.15, 0.80, "3. Faithfulness Verifier (Algorithm 1)",
             "Entity Grounding + SHAP Polarity + Safety Gate\n(0.36 ms median | F >= 0.78)",
             fc="#D1FAE5", ec="#047857", title_color="#065F46", lw=1.6)
    draw_box(ax, 3.70, 0.36, 3.15, 0.50, "Deterministic Verified Playbook",
             "Abstain on hallucination or injection", fc="#FEE2E2", ec="#DC2626", title_color="#991B1B", fontsize=6.8)

    # Zone 3 boxes
    draw_box(ax, 7.48, 3.15, 2.24, 0.85, "Windows Firewall Enforcer",
             "netsh advfirewall\n(Gateway/Host Lockout Guard)", fc="#FFEDD5", ec="#EA580C", fontsize=6.9)
    draw_box(ax, 7.48, 1.80, 2.24, 0.90, "React Dashboard & Tray",
             "Live Apps, SHAP Plots,\nTrust IP, PDF Analytics", fc="#FFFFFF", ec="#EA580C", fontsize=6.9)
    draw_box(ax, 7.48, 0.45, 2.24, 0.85, "Alert Channels",
             "Email (Rate-Limited) +\nDiscord / Slack / Telegram", fc="#FFFFFF", ec="#EA580C", fontsize=6.9)

    # Arrows inside Zone 1
    draw_arrow(ax, 0.94, 3.28, 0.94, 3.00, color="#1D4ED8")
    draw_arrow(ax, 2.41, 3.28, 2.41, 3.00, color="#1D4ED8")
    draw_arrow(ax, 0.94, 2.22, 1.25, 1.90, color="#1D4ED8")
    draw_arrow(ax, 2.41, 2.22, 2.10, 1.90, color="#1D4ED8")
    draw_arrow(ax, 1.67, 1.18, 1.67, 0.92, color="#475569")

    # Zone 1 -> Zone 2
    draw_arrow(ax, 3.07, 1.54, 3.70, 3.64, color="#047857", label="Alert + SHAP", lx=3.38, ly=2.85)

    # Zone 2 internal
    draw_arrow(ax, 5.275, 3.28, 5.275, 2.94, color="#047857")
    draw_arrow(ax, 5.275, 2.22, 5.275, 1.90, color="#047857")
    draw_arrow(ax, 5.275, 1.10, 5.275, 0.86, color="#DC2626", ls="--", label="Fail", lx=5.62, ly=0.98)

    # Zone 2 -> Zone 3
    draw_arrow(ax, 6.85, 1.50, 7.48, 2.25, color="#047857", label="Pass", lx=7.16, ly=2.05)
    draw_arrow(ax, 6.85, 0.61, 7.48, 1.95, color="#DC2626", ls="--")

    # Zone 3 internal (Closed-loop enforcement + notifications)
    draw_arrow(ax, 8.60, 2.70, 8.60, 3.15, color="#C2410C", label="Auto/Manual", lx=8.60, ly=2.92)
    draw_arrow(ax, 8.60, 1.80, 8.60, 1.30, color="#C2410C")

    plt.tight_layout(pad=0.2)
    pdf_path = OUT_DIR / "fig0_architecture.pdf"
    png_path = OUT_DIR / "fig0_architecture.png"
    fig.savefig(pdf_path, bbox_inches="tight")
    fig.savefig(png_path, dpi=300, bbox_inches="tight")
    plt.close(fig)
    print(f"[ok] Wrote {pdf_path} and {png_path}")


if __name__ == "__main__":
    main()
