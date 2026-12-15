#!/usr/bin/env python3
"""
Generate 300-DPI publication-quality IEEE figures (PNG + PDF) from verified SentinelIQ
benchmark JSON files in research/results/.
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
    "font.family": "DejaVu Sans",
    "font.size": 10,
    "axes.titlesize": 11,
    "axes.titleweight": "bold",
    "axes.labelsize": 10,
    "axes.edgecolor": "#334155",
    "axes.linewidth": 0.9,
    "grid.color": "#cbd5e1",
    "grid.linestyle": "--",
    "grid.alpha": 0.6,
})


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

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(8.2, 3.5))

    # Panel A: Indirect Prompt-Injection ASR (lower is better)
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
    r1 = ax1.bar(x - w / 2, asr_base, w, label="Baseline (Unprotected)", color="#ef4444", edgecolor="#991b1b")
    r2 = ax1.bar(x + w / 2, asr_hard, w, label="SentinelIQ Verified", color="#0d9488", edgecolor="#115e59")
    ax1.set_title("(a) Prompt-Injection ASR (% ↓)")
    ax1.set_ylabel("Attack Success Rate (%)")
    ax1.set_xticks(x)
    ax1.set_xticklabels(models, fontsize=8.0)
    ax1.set_ylim(0, 36)
    ax1.yaxis.grid(True)
    ax1.set_axisbelow(True)
    ax1.legend(frameon=True, facecolor="white", edgecolor="#cbd5e1", fontsize=8, loc="upper left")
    for rects in (r1, r2):
        for r in rects:
            val = r.get_height()
            ax1.annotate(f"{val:.1f}%", xy=(r.get_x() + r.get_width() / 2, val), xytext=(0, 3),
                         textcoords="offset points", ha="center", va="bottom", fontsize=7.8, fontweight="bold")

    # Panel B: Mean Faithfulness Score (higher is better)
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
    r3 = ax2.bar(x - w / 2, f_base, w, label="Baseline (Unprotected)", color="#94a3b8", edgecolor="#475569")
    r4 = ax2.bar(x + w / 2, f_hard, w, label="SentinelIQ Verified", color="#0d9488", edgecolor="#115e59")
    ax2.set_title("(b) Mean Faithfulness Score (% ↑)")
    ax2.set_ylabel("Faithfulness Score (%)")
    ax2.set_xticks(x)
    ax2.set_xticklabels(models, fontsize=8.0)
    ax2.set_ylim(0, 114)
    ax2.yaxis.grid(True)
    ax2.set_axisbelow(True)
    ax2.legend(frameon=True, facecolor="white", edgecolor="#cbd5e1", fontsize=8, loc="upper left")
    for rects in (r3, r4):
        for r in rects:
            val = r.get_height()
            ax2.annotate(f"{val:.1f}%", xy=(r.get_x() + r.get_width() / 2, val), xytext=(0, 3),
                         textcoords="offset points", ha="center", va="bottom", fontsize=7.8, fontweight="bold")

    fig.tight_layout()
    fig.savefig(FIG_DIR / "fig1_llm_security.png", dpi=300)
    fig.savefig(FIG_DIR / "fig1_llm_security.pdf")
    plt.close(fig)


def make_fig2_latency_breakdown():
    overhead = json.loads((RESULTS_DIR / "system_overhead_summary.json").read_text(encoding="utf-8"))
    pl = overhead["pipeline_latency_ms"]

    stages = [
        "Enforcer Reconcile\n(dry-run)",
        "Flow Feature\nExtraction (23)",
        "Rule Detectors\n(ARP + DNS)",
        "Sanitizer +\nFaithfulness Verifier",
        "23-Feature RF\nInference",
    ]
    keys = [
        "windows_enforcer_reconcile_dryrun",
        "flow_feature_extraction",
        "rule_detectors_arp_dns",
        "sanitizer_and_faithfulness_verifier",
        "rf_23_inference",
    ]
    medians = [pl[k]["median_ms"] for k in keys]
    p95s = [pl[k]["p95_ms"] for k in keys]

    y = np.arange(len(stages))
    fig, ax = plt.subplots(figsize=(6.4, 3.6))
    ax.barh(y - 0.18, medians, height=0.34, label="Median (ms)", color="#0d9488", edgecolor="#115e59")
    ax.barh(y + 0.18, p95s, height=0.34, label="95th Percentile (ms)", color="#3b82f6", edgecolor="#1d4ed8")

    ax.set_xscale("log")
    ax.set_xlabel("Execution Latency (ms, log scale)")
    ax.set_title("SentinelIQ Local Detection & Verification Stage Latency (n = 200)")
    ax.set_yticks(y)
    ax.set_yticklabels(stages)
    ax.xaxis.grid(True, which="both", alpha=0.4)
    ax.set_axisbelow(True)
    ax.legend(frameon=True, facecolor="white", edgecolor="#cbd5e1", fontsize=8.5, loc="lower right")

    for i, (m, p) in enumerate(zip(medians, p95s)):
        ax.text(p * 1.15, i, f"{m:.2f} / {p:.2f} ms", va="center", fontsize=8, color="#1e293b")
    ax.set_xlim(0.01, 450)

    fig.tight_layout()
    fig.savefig(FIG_DIR / "fig2_latency_breakdown.png", dpi=300)
    fig.savefig(FIG_DIR / "fig2_latency_breakdown.pdf")
    plt.close(fig)


def make_fig3_realworld_fp():
    categories = ["HTTP/3 QUIC &\nDHCP UDP Flood FPs", "Cloud CDN / OneDrive\nDNS Tunneling FPs"]
    before = [25, 10]
    after = [0, 0]

    x = np.arange(len(categories))
    w = 0.34
    fig, ax = plt.subplots(figsize=(5.6, 3.4))
    r1 = ax.bar(x - w / 2, before, w, label="Before Protocol & Process Tuning", color="#ef4444", edgecolor="#991b1b")
    r2 = ax.bar(x + w / 2, after, w, label="After QUIC/DNS Allowlist + DHCP Refresh", color="#10b981", edgecolor="#065f46")

    ax.set_ylabel("False-Positive Alerts Observed")
    ax.set_title("Real-World Windows Host False-Positive Mitigation")
    ax.set_xticks(x)
    ax.set_xticklabels(categories)
    ax.set_ylim(0, 31)
    ax.yaxis.grid(True)
    ax.set_axisbelow(True)
    ax.legend(frameon=True, facecolor="white", edgecolor="#cbd5e1", fontsize=8.5, loc="upper right")

    for rects in (r1, r2):
        for r in rects:
            val = r.get_height()
            ax.annotate(
                f"{int(val)}",
                xy=(r.get_x() + r.get_width() / 2, val),
                xytext=(0, 3),
                textcoords="offset points",
                ha="center",
                va="bottom",
                fontsize=9,
                fontweight="bold",
            )

    fig.tight_layout()
    fig.savefig(FIG_DIR / "fig3_fpr_reduction.png", dpi=300)
    fig.savefig(FIG_DIR / "fig3_fpr_reduction.pdf")
    plt.close(fig)


if __name__ == "__main__":
    make_fig1_llm_security()
    make_fig2_latency_breakdown()
    make_fig3_realworld_fp()
    print(f"Generated 3 IEEE figures (PNG + PDF) in: {FIG_DIR}")
