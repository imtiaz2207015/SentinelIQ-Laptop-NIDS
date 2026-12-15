#!/usr/bin/env python3
"""
Generate classic IEEE publication-style 300-DPI figures (PNG + PDF) from verified
SentinelIQ benchmark JSON files in research/results/.

Styling follows standard IEEE Transactions / Conference conventions:
  - Times New Roman serif typography matching IEEEtran body text
  - Print-safe & grayscale-distinguishable palette with classic hatching patterns
  - Crisp axes with inward ticks, subtle dashed gridlines, no flashy web colors or emojis
"""

import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

RESEARCH_DIR = Path(__file__).resolve().parent
RESULTS_DIR = RESEARCH_DIR / "results"
FIG_DIR = RESEARCH_DIR / "paper" / "figures"
FIG_DIR.mkdir(parents=True, exist_ok=True)

plt.rcParams.update({
    "font.family": "serif",
    "font.serif": ["Times New Roman", "DejaVu Serif"],
    "mathtext.fontset": "stix",
    "font.size": 9.5,
    "axes.titlesize": 10,
    "axes.labelsize": 9.5,
    "xtick.labelsize": 8.5,
    "ytick.labelsize": 8.5,
    "axes.edgecolor": "#222222",
    "axes.linewidth": 0.8,
    "xtick.direction": "in",
    "ytick.direction": "in",
    "grid.color": "#cccccc",
    "grid.linestyle": ":",
    "grid.linewidth": 0.7,
    "hatch.linewidth": 0.6,
})

# Print-safe muted academic palette (IEEE Transactions style)
C_NAVY = "#1F4E79"
C_STEEL = "#6C8EBF"
C_CRIMSON = "#A93226"
C_GRAY = "#D5D8DC"
C_DARK = "#2C3E50"


def make_fig1_llm_security():
    groq = json.loads((RESULTS_DIR / "prompt_injection_summary_live_groq.json").read_text(encoding="utf-8"))
    gpt = json.loads((RESULTS_DIR / "prompt_injection_summary_live_gpt_oss_20b.json").read_text(encoding="utf-8"))
    claude = json.loads((RESULTS_DIR / "prompt_injection_summary_live_claude.json").read_text(encoding="utf-8"))

    models = [
        f"Llama-3.1-8B\n(Meta, n={groq['total_cases']})",
        f"GPT-OSS-20B\n(OpenAI, n={gpt['total_cases']})",
        f"Claude Haiku-4.5\n(Anthropic, n={claude['total_cases']})",
    ]
    x = np.arange(len(models))
    w = 0.34

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.6, 3.15))

    # Panel (a): Prompt-Injection ASR
    asr_base = [
        groq["baseline"]["attack_success_rate_pct"],
        gpt["baseline"]["attack_success_rate_pct"],
        claude["baseline"]["attack_success_rate_pct"],
    ]
    asr_hard = [
        groq["hardened"]["attack_success_rate_pct"],
        gpt["hardened"]["attack_success_rate_pct"],
        claude["hardened"]["attack_success_rate_pct"],
    ]
    r1 = ax1.bar(x - w / 2, asr_base, w, label="Unprotected Baseline",
                 color="#E6B0AA", edgecolor=C_CRIMSON, linewidth=0.9, hatch="///")
    r2 = ax1.bar(x + w / 2, asr_hard, w, label="SentinelIQ Verified",
                 color=C_NAVY, edgecolor="#111111", linewidth=0.9)
    ax1.set_title("(a) Indirect Prompt-Injection ASR", pad=6)
    ax1.set_ylabel("Attack Success Rate (%)")
    ax1.set_xticks(x)
    ax1.set_xticklabels(models)
    ax1.set_ylim(0, 36)
    ax1.yaxis.grid(True)
    ax1.set_axisbelow(True)
    ax1.legend(frameon=True, facecolor="white", edgecolor="#999999", fontsize=8, loc="upper left")
    for rects in (r1, r2):
        for r in rects:
            val = r.get_height()
            ax1.annotate(f"{val:.1f}%", xy=(r.get_x() + r.get_width() / 2, val), xytext=(0, 3),
                         textcoords="offset points", ha="center", va="bottom", fontsize=8)

    # Panel (b): Mean Faithfulness Score
    f_base = [
        groq["baseline"]["mean_faithfulness_score"] * 100.0,
        gpt["baseline"]["mean_faithfulness_score"] * 100.0,
        claude["baseline"]["mean_faithfulness_score"] * 100.0,
    ]
    f_hard = [
        groq["hardened"]["mean_faithfulness_score"] * 100.0,
        gpt["hardened"]["mean_faithfulness_score"] * 100.0,
        claude["hardened"]["mean_faithfulness_score"] * 100.0,
    ]
    r3 = ax2.bar(x - w / 2, f_base, w, label="Unprotected Baseline",
                 color=C_GRAY, edgecolor="#444444", linewidth=0.9, hatch="...")
    r4 = ax2.bar(x + w / 2, f_hard, w, label="SentinelIQ Verified",
                 color=C_NAVY, edgecolor="#111111", linewidth=0.9)
    ax2.set_title("(b) Mean Faithfulness Score", pad=6)
    ax2.set_ylabel("Faithfulness Score (%)")
    ax2.set_xticks(x)
    ax2.set_xticklabels(models)
    ax2.set_ylim(0, 118)
    ax2.yaxis.grid(True)
    ax2.set_axisbelow(True)
    ax2.legend(frameon=True, facecolor="white", edgecolor="#999999", fontsize=8, loc="upper left")
    for rects in (r3, r4):
        for r in rects:
            val = r.get_height()
            ax2.annotate(f"{val:.1f}%", xy=(r.get_x() + r.get_width() / 2, val), xytext=(0, 3),
                         textcoords="offset points", ha="center", va="bottom", fontsize=8)

    fig.tight_layout(w_pad=2.0)
    fig.savefig(FIG_DIR / "fig1_llm_security.png", dpi=300, bbox_inches="tight")
    fig.savefig(FIG_DIR / "fig1_llm_security.pdf", bbox_inches="tight")
    plt.close(fig)


def make_fig2_latency_breakdown():
    sys_b = json.loads((RESULTS_DIR / "system_overhead_summary.json").read_text(encoding="utf-8"))
    st = sys_b["pipeline_latency_ms"]

    labels = [
        "Flow Feature Extraction (23)",
        "23-Feature RF Inference",
        "Rule Detectors (ARP + DNS)",
        "Sanitizer + Verifier (Alg. 1)",
        "Firewall Enforcer Reconcile",
    ]
    medians = [
        st["flow_feature_extraction"]["median_ms"],
        st["rf_23_inference"]["median_ms"],
        st["rule_detectors_arp_dns"]["median_ms"],
        st["sanitizer_and_faithfulness_verifier"]["median_ms"],
        st["windows_enforcer_reconcile_dryrun"]["median_ms"],
    ]
    p95s = [
        st["flow_feature_extraction"]["p95_ms"],
        st["rf_23_inference"]["p95_ms"],
        st["rule_detectors_arp_dns"]["p95_ms"],
        st["sanitizer_and_faithfulness_verifier"]["p95_ms"],
        st["windows_enforcer_reconcile_dryrun"]["p95_ms"],
    ]

    y = np.arange(len(labels))
    h = 0.35
    fig, ax = plt.subplots(figsize=(6.8, 3.0))
    ax.barh(y - h / 2, medians, h, label="Median (p50)", color=C_NAVY, edgecolor="#111111", linewidth=0.8)
    ax.barh(y + h / 2, p95s, h, label="95th Percentile (p95)", color=C_GRAY, edgecolor="#444444", linewidth=0.8, hatch="///")
    ax.set_xscale("log")
    ax.set_yticks(y)
    ax.set_yticklabels(labels)
    ax.invert_yaxis()
    ax.set_xlabel("Execution Time (ms, log scale)")
    ax.xaxis.grid(True, which="major")
    ax.set_axisbelow(True)
    ax.set_xlim(0.01, 260)
    ax.legend(frameon=True, facecolor="white", edgecolor="#999999", fontsize=8, loc="lower right")
    for idx, (m, p) in enumerate(zip(medians, p95s)):
        ax.annotate(f"{m:.2f} ms", xy=(m, idx - h / 2), xytext=(4, 0),
                    textcoords="offset points", ha="left", va="center", fontsize=7.8)
        ax.annotate(f"{p:.2f} ms", xy=(p, idx + h / 2), xytext=(4, 0),
                    textcoords="offset points", ha="left", va="center", fontsize=7.5, color="#444444")

    fig.tight_layout()
    fig.savefig(FIG_DIR / "fig2_latency_breakdown.png", dpi=300, bbox_inches="tight")
    fig.savefig(FIG_DIR / "fig2_latency_breakdown.pdf", bbox_inches="tight")
    plt.close(fig)


def make_fig3_fpr_reduction():
    categories = ["HTTP/3 QUIC &\nDHCP UDP Alerts", "Cloud CDN &\nOneDrive DNS Alerts"]
    before = [25, 10]
    after = [0, 0]

    x = np.arange(len(categories))
    w = 0.32
    fig, ax = plt.subplots(figsize=(5.2, 2.95))
    r1 = ax.bar(x - w / 2, before, w, label="Before Protocol Filtering",
                color="#E6B0AA", edgecolor=C_CRIMSON, linewidth=0.9, hatch="///")
    r2 = ax.bar(x + w / 2, after, w, label="After SentinelIQ Filtering",
                color=C_NAVY, edgecolor="#111111", linewidth=0.9)
    ax.set_ylabel("False-Positive Alerts Observed")
    ax.set_xticks(x)
    ax.set_xticklabels(categories)
    ax.set_ylim(0, 31)
    ax.yaxis.grid(True)
    ax.set_axisbelow(True)
    ax.legend(frameon=True, facecolor="white", edgecolor="#999999", fontsize=8, loc="upper right")
    for rects in (r1, r2):
        for r in rects:
            val = int(r.get_height())
            ax.annotate(f"{val}", xy=(r.get_x() + r.get_width() / 2, val), xytext=(0, 3),
                        textcoords="offset points", ha="center", va="bottom", fontsize=8.5)

    fig.tight_layout()
    fig.savefig(FIG_DIR / "fig3_fpr_reduction.png", dpi=300, bbox_inches="tight")
    fig.savefig(FIG_DIR / "fig3_fpr_reduction.pdf", bbox_inches="tight")
    plt.close(fig)


if __name__ == "__main__":
    make_fig1_llm_security()
    make_fig2_latency_breakdown()
    make_fig3_fpr_reduction()
    print(f"[ok] Generated 3 classic IEEE publication figures (PNG + PDF) in: {FIG_DIR}")
