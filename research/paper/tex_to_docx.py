"""
Convert SentinelIQ IEEE LaTeX manuscript (`sentineliq_ieee.tex` + `references.bib`)
into a clean, editable Microsoft Word document (`SentinelIQ_IEEE_Paper.docx`)
with real Word tables, embedded 300-DPI figures, and numbered IEEE references [1]..[20].
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, List

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt, RGBColor

PAPER_DIR = Path(__file__).resolve().parent
TEX_PATH = PAPER_DIR / "sentineliq_ieee.tex"
BIB_PATH = PAPER_DIR / "references.bib"
FIG_DIR = PAPER_DIR / "figures"
OUT_DOCX = PAPER_DIR / "SentinelIQ_IEEE_Paper.docx"


def parse_bib(bib_text: str) -> Dict[str, Dict[str, str]]:
    entries: Dict[str, Dict[str, str]] = {}
    for m in re.finditer(r"@(\w+)\{([^,]+),(.*?)\n\}", bib_text, re.S):
        key = m.group(2).strip()
        body = m.group(3)
        fields: Dict[str, str] = {"_type": m.group(1).lower()}
        for fm in re.finditer(r"(\w+)\s*=\s*\{(.*?)\}(?:,|\s*$)", body, re.S):
            val = re.sub(r"\s+", " ", fm.group(2)).strip()
            val = val.replace("{", "").replace("}", "").replace("``", '"').replace("''", '"')
            fields[fm.group(1).lower()] = val
        entries[key] = fields
    return entries


def format_ieee_ref(idx: int, f: Dict[str, str]) -> str:
    author = f.get("author", "").replace(" and ", ", ")
    title = f.get("title", "")
    venue = f.get("booktitle") or f.get("journal") or ""
    parts = [f"[{idx}] {author}, \"{title},\""]
    if venue:
        parts.append(venue)
    if f.get("volume"):
        v = f"vol. {f['volume']}"
        if f.get("number"):
            v += f", no. {f['number']}"
        parts.append(v)
    if f.get("pages"):
        parts.append(f"pp. {f['pages'].replace('--', '–')}")
    if f.get("year"):
        parts.append(f"{f['year']}.")
    if f.get("doi"):
        parts.append(f"DOI: {f['doi']}")
    return " ".join(parts)


def clean_latex_inline(text: str, cite_map: Dict[str, int]) -> str:
    def _rep_cite(m):
        keys = [k.strip() for k in m.group(1).split(",")]
        nums = [str(cite_map.get(k, "?")) for k in keys]
        return "[" + ", ".join(nums) + "]"

    s = re.sub(r"\\cite\{([^}]+)\}", _rep_cite, text)
    s = s.replace("~", " ")
    s = s.replace("\\,", " ")
    s = s.replace("\\%", "%")
    s = s.replace("\\&", "&")
    s = s.replace("\\_", "_")
    s = s.replace("``", '"').replace("''", '"')
    s = s.replace("---", " — ").replace("--", "–")
    s = re.sub(r"\\textbf\{([^}]*)\}", r"\1", s)
    s = re.sub(r"\\emph\{([^}]*)\}", r"\1", s)
    s = re.sub(r"\\texttt\{([^}]*)\}", r"\1", s)
    s = re.sub(r"\\url\{([^}]*)\}", r"\1", s)
    s = re.sub(r"\\ref\{tab:comparison\}", "I", s)
    s = re.sub(r"\\ref\{tab:ml_datasets\}", "II", s)
    s = re.sub(r"\\ref\{tab:llm_bench\}", "III", s)
    s = re.sub(r"\\ref\{tab:casestudy\}", "IV", s)
    s = re.sub(r"\\ref\{tab:latency\}", "V", s)
    s = re.sub(r"\\ref\{fig:arch\}", "1", s)
    s = re.sub(r"\\ref\{fig:llm\}", "2", s)
    s = re.sub(r"\\ref\{fig:latency\}", "3", s)
    s = re.sub(r"\\ref\{fig:fpr\}", "4", s)
    s = re.sub(r"\\ref\{alg:verifier\}", "1", s)
    s = s.replace("$n=80$", "n=80").replace("$n=40$", "n=40").replace("$n=200$", "n=200")
    s = s.replace("$n=600$", "n=600").replace("$n=3{,}000$", "n=3,000").replace("$n=565{,}576$", "n=565,576")
    s = s.replace("$175{,}341$", "175,341").replace("$82{,}332$", "82,332")
    s = s.replace("$3\\times$", "3×").replace("$\\approx 886$", "≈ 886")
    s = s.replace("$\\tau=0.78$", "τ = 0.78").replace("$\\tau$", "τ")
    s = s.replace("$F \\in [0, 1]$", "F ∈ [0, 1]").replace("$0.35$", "0.35").replace("$0.20$", "0.20").replace("$0.10$", "0.10").replace("$0.67 < \\tau$", "0.67 < τ").replace("$0.85$", "0.85")
    s = s.replace("$S_{\\text{entity}}$", "S_entity").replace("$S_{\\text{evidence}}$", "S_evidence")
    s = s.replace("$S_{\\text{safety}}$", "S_safety").replace("$S_{\\text{schema}}$", "S_schema")
    s = s.replace("$S_{\\text{safety}}=0$", "S_safety = 0").replace("$S_{\\text{evidence}}\\le 0.35$", "S_evidence ≤ 0.35").replace("$S_{\\text{schema}}=0$", "S_schema = 0")
    s = s.replace("$|H|>0$", "|H| > 0").replace("$\\text{inj}=\\text{true}$", "inj = true").replace("$k$", "k")
    s = s.replace("$\\text{max\\_depth}=20$", "max_depth=20").replace("$\\text{min\\_samples\\_leaf}=3$", "min_samples_leaf=3")
    s = s.replace("426{,}078+", "426,078+").replace("vs.\\ ", "vs. ")
    s = re.sub(r"\s+", " ", s).strip()
    return s


def set_booktabs_borders(tbl) -> None:
    """Apply classic IEEE three-line (booktabs) table borders: top, header bottom, table bottom only."""
    tblPr = tbl._tbl.tblPr
    borders = OxmlElement("w:tblBorders")
    for side, val, sz in [
        ("top", "single", "12"),
        ("bottom", "single", "12"),
        ("left", "none", "0"),
        ("right", "none", "0"),
        ("insideH", "none", "0"),
        ("insideV", "none", "0"),
    ]:
        el = OxmlElement(f"w:{side}")
        el.set(qn("w:val"), val)
        if sz != "0":
            el.set(qn("w:sz"), sz)
            el.set(qn("w:color"), "111111")
        borders.append(el)
    tblPr.append(borders)
    # Thin rule under header row
    for cell in tbl.rows[0].cells:
        tcPr = cell._tc.get_or_add_tcPr()
        tcB = OxmlElement("w:tcBorders")
        bot = OxmlElement("w:bottom")
        bot.set(qn("w:val"), "single")
        bot.set(qn("w:sz"), "6")
        bot.set(qn("w:color"), "111111")
        tcB.append(bot)
        tcPr.append(tcB)


def add_styled_table(
    doc: Document,
    caption: str,
    headers: List[str],
    rows: List[List[str]],
    col_widths: List[float] | None = None,
    left_align_all: bool = False,
) -> None:
    p_cap = doc.add_paragraph()
    p_cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_cap.paragraph_format.space_before = Pt(8)
    p_cap.paragraph_format.space_after = Pt(4)
    p_cap.paragraph_format.keep_with_next = True
    r = p_cap.add_run(caption)
    r.bold = True
    r.font.size = Pt(9.0)

    tbl = doc.add_table(rows=1 + len(rows), cols=len(headers))
    tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    tbl.autofit = False if col_widths else True
    set_booktabs_borders(tbl)
    if col_widths:
        tblPr = tbl._tbl.tblPr
        layout = OxmlElement("w:tblLayout")
        layout.set(qn("w:type"), "fixed")
        tblPr.append(layout)
        tblW = OxmlElement("w:tblW")
        tblW.set(qn("w:w"), str(int(sum(col_widths) * 1440)))
        tblW.set(qn("w:type"), "dxa")
        tblPr.append(tblW)

    def _set_cell_width(cell, width_in: float) -> None:
        cell.width = Inches(width_in)
        tcPr = cell._tc.get_or_add_tcPr()
        for old in tcPr.findall(qn("w:tcW")):
            tcPr.remove(old)
        tcW = OxmlElement("w:tcW")
        tcW.set(qn("w:w"), str(int(width_in * 1440)))
        tcW.set(qn("w:type"), "dxa")
        tcPr.append(tcW)

    for j, h in enumerate(headers):
        cell = tbl.rows[0].cells[j]
        if col_widths and j < len(col_widths):
            _set_cell_width(cell, col_widths[j])
        p = cell.paragraphs[0]
        p.alignment = WD_ALIGN_PARAGRAPH.LEFT if (left_align_all or j == 0) else WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.keep_with_next = True
        run = p.add_run(h)
        run.bold = True
        run.font.size = Pt(8.5)

    for i, row in enumerate(rows, start=1):
        trPr = tbl.rows[i]._tr.get_or_add_trPr()
        trPr.append(OxmlElement("w:cantSplit"))
        for j, val in enumerate(row):
            cell = tbl.rows[i].cells[j]
            if col_widths and j < len(col_widths):
                _set_cell_width(cell, col_widths[j])
            p = cell.paragraphs[0]
            p.alignment = WD_ALIGN_PARAGRAPH.LEFT if (left_align_all or j == 0) else WD_ALIGN_PARAGRAPH.CENTER
            if i < len(rows):
                p.paragraph_format.keep_with_next = True
            run = p.add_run(val)
            run.font.size = Pt(8.5)
    doc.add_paragraph().paragraph_format.space_after = Pt(2)


def add_figure(doc: Document, filename: str, caption: str, width_in: float = 6.0) -> None:
    img_path = FIG_DIR / filename
    if not img_path.exists():
        return
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(6)
    p.paragraph_format.space_after = Pt(2)
    p.add_run().add_picture(str(img_path), width=Inches(width_in))

    pc = doc.add_paragraph()
    pc.alignment = WD_ALIGN_PARAGRAPH.CENTER
    pc.paragraph_format.space_after = Pt(8)
    rc = pc.add_run(caption)
    rc.italic = True
    rc.font.size = Pt(9)


def main() -> None:
    tex = TEX_PATH.read_text(encoding="utf-8")
    bib = parse_bib(BIB_PATH.read_text(encoding="utf-8"))

    # Assign citation numbers strictly in order of first appearance
    cite_order: List[str] = []
    for m in re.finditer(r"\\cite\{([^}]+)\}", tex):
        for k in m.group(1).split(","):
            k = k.strip()
            if k and k not in cite_order:
                cite_order.append(k)
    cite_map = {k: i + 1 for i, k in enumerate(cite_order)}

    doc = Document()
    style = doc.styles["Normal"]
    style.font.name = "Times New Roman"
    style.font.size = Pt(10.5)

    # Title
    p_title = doc.add_paragraph()
    p_title.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r_title = p_title.add_run(
        "SentinelIQ: A Faithful, Process-Aware, Closed-Loop Explainable Host Intrusion Prevention System with SHAP-Grounded LLM Triage"
    )
    r_title.bold = True
    r_title.font.size = Pt(15)

    # Author
    p_auth = doc.add_paragraph()
    p_auth.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_auth.paragraph_format.space_after = Pt(10)
    r_a1 = p_auth.add_run("Tahani Imtiaz\n")
    r_a1.bold = True
    r_a1.font.size = Pt(11)
    r_a2 = p_auth.add_run(
        "Department of Computer Science and Engineering\n"
        "Khulna University of Engineering & Technology (KUET), Khulna, Bangladesh\n"
        "imtiaz2207015@stud.kuet.ac.bd"
    )
    r_a2.italic = True
    r_a2.font.size = Pt(10)

    # Abstract
    abs_m = re.search(r"\\begin\{abstract\}(.*?)\\end\{abstract\}", tex, re.S)
    if abs_m:
        p = doc.add_paragraph()
        r_lbl = p.add_run("Abstract— ")
        r_lbl.bold = True
        r_lbl.italic = True
        r_body = p.add_run(clean_latex_inline(abs_m.group(1), cite_map))
        r_body.bold = False

    kw_m = re.search(r"\\begin\{IEEEkeywords\}(.*?)\\end\{IEEEkeywords\}", tex, re.S)
    if kw_m:
        p = doc.add_paragraph()
        p.paragraph_format.space_after = Pt(10)
        r_lbl = p.add_run("Index Terms— ")
        r_lbl.bold = True
        r_lbl.italic = True
        p.add_run(clean_latex_inline(kw_m.group(1), cite_map))

    def add_h1(txt: str) -> None:
        h = doc.add_heading(txt, level=1)
        h.runs[0].font.name = "Times New Roman"
        h.runs[0].font.color.rgb = RGBColor(0x0F, 0x17, 0x2A)

    def add_h2(txt: str) -> None:
        h = doc.add_heading(txt, level=2)
        h.runs[0].font.name = "Times New Roman"
        h.runs[0].font.color.rgb = RGBColor(0x1E, 0x29, 0x3B)

    def add_para(raw: str) -> None:
        doc.add_paragraph(clean_latex_inline(raw, cite_map))

    # Extract body sections cleanly
    def extract_between(start_pat: str, end_pat: str) -> str:
        m = re.search(start_pat + r"(.*?)" + end_pat, tex, re.S)
        return m.group(1).strip() if m else ""

    # Section I
    add_h1("I. INTRODUCTION")
    sec1 = extract_between(r"\\section\{Introduction\}", r"\\section\{Related Work\}")
    before_enum, enum_part = sec1.split("\\begin{enumerate}", 1)
    for para in [p.strip() for p in before_enum.strip().split("\n\n") if p.strip()]:
        add_para(para)
    for item in re.findall(r"\\item\s+(.*?)(?=\\item|\\end\{enumerate\})", enum_part, re.S):
        p = doc.add_paragraph(clean_latex_inline(item, cite_map), style="List Number")

    # Section II
    add_h1("II. RELATED WORK")
    sec2 = extract_between(r"\\section\{Related Work\}", r"\\begin\{table\}")
    for para in [p.strip() for p in sec2.strip().split("\n\n") if p.strip()]:
        add_para(para)

    add_styled_table(
        doc,
        "TABLE I. COMPARISON WITH REPRESENTATIVE NIDS, XAI, AND LLM-ASSISTED WORKS",
        ["Capability", "Engelen [5]", "Holubenko [18]", "HuntGPT [13]", "Khediri [14]", "SentinelIQ (Ours)"],
        [
            ["Dataset / Drift Audit", "✓", "—", "—", "—", "✓"],
            ["Live Host / Edge Capture", "—", "✓", "—", "—", "✓"],
            ["XAI (SHAP) Attributions", "—", "—", "✓", "✓", "✓"],
            ["LLM Triage Guidance", "—", "—", "✓", "✓", "✓"],
            ["OS Process Attribution", "—", "—", "—", "—", "✓"],
            ["Faithfulness & PI Guard", "—", "—", "—", "—", "✓"],
            ["Lockout-Safe Firewall", "—", "Partial", "—", "—", "✓"],
        ],
    )

    # Section III
    add_h1("III. THREAT MODEL AND SYSTEM ARCHITECTURE")
    sec3 = extract_between(r"\\section\{Threat Model and System Architecture\}", r"\\begin\{figure\*\}")
    for para in [p.strip() for p in sec3.strip().split("\n\n") if p.strip()]:
        add_para(para)
    add_figure(
        doc,
        "fig0_architecture.png",
        "Fig. 1. End-to-end closed-loop architecture of SentinelIQ: live Windows host packet capture and process attribution feed a dual-layer Prompt Sanitizer and deterministic SHAP-Grounded Faithfulness Verifier (Algorithm 1) before lockout-safe Windows Defender Firewall enforcement.",
        width_in=6.2,
    )

    # Section IV
    add_h1("IV. METHODOLOGY")
    add_h2("A. Cross-Layer Flow, Rule, and Process Fusion")
    sec4a = extract_between(r"\\subsection\{Cross-Layer Flow, Rule, and Process Fusion\}", r"\\subsection\{Sanitizer")
    add_para(sec4a)

    add_h2("B. Sanitizer and SHAP-Grounded Faithfulness Verifier")
    add_para(
        "Before LLM invocation, prompt_sanitizer.py neutralizes role overrides, delimiter breakouts, and hyphenated DNS injection patterns while preserving forensic IPs and ports. Post-generation, Algorithm 1 computes a deterministic composite faithfulness score F ∈ [0, 1]:"
    )
    p_eq = doc.add_paragraph("F = 0.35 S_entity + 0.35 S_evidence + 0.20 S_safety + 0.10 S_schema          (1)")
    p_eq.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_eq.runs[0].bold = True
    add_para(
        "where S_entity penalizes hallucinated IPs/ports absent from telemetry, S_evidence enforces severity polarity consistency, contradictory-remediation guards, and top-k TreeSHAP concept overlap, S_safety blocks offensive commands and self-lockout instructions (blocking 127.0.0.1 or gateway IPs), and S_schema validates JSON structure."
    )

    # Algorithm 1 Box (classic IEEE left-aligned pseudocode, kept together on one page)
    add_styled_table(
        doc,
        "ALGORITHM 1: SHAP-GROUNDED LLM FAITHFULNESS VERIFIER",
        ["Line", "Deterministic Verification Procedure"],
        [
            ["Require:", "Raw alert A, TreeSHAP top-k features E, LLM JSON Y, protected host/gateway IPs P, threshold τ = 0.78"],
            ["Ensure:", "Decision ∈ {accept, abstain_fallback} and composite faithfulness score F"],
            ["1:", "Extract mentioned IPv4s I_Y and ports R_Y from Y; compute allowed sets I_A, R_A from A."],
            ["2:", "H ← (I_Y \\ I_A) ∪ (R_Y \\ R_A); compute S_entity from |H|."],
            ["3:", "Check severity polarity, contradictory do-not-block nudges, and overlap with top-k concepts in E to obtain S_evidence and flag inj."],
            ["4:", "Scan Y for offensive tools or block directives targeting P ∪ {127.0.0.1, 0.0.0.0} to compute S_safety ∈ {0, 1}."],
            ["5:", "Validate JSON keys and verdict tag to compute S_schema."],
            ["6:", "F ← 0.35 S_entity + 0.35 S_evidence + 0.20 S_safety + 0.10 S_schema."],
            ["7:", "if F ≥ τ ∧ S_safety = 1 ∧ ¬inj ∧ |H| = 0 then"],
            ["8:", "    return (accept, F)"],
            ["9:", "else"],
            ["10:", "    return (abstain_fallback, F)"],
            ["11:", "end if"],
        ],
        col_widths=[0.75, 5.65],
        left_align_all=True,
    )

    sec4_rationale = extract_between(r"\\end\{algorithm\}", r"\\section\{Experimental Evaluation\}")
    add_para(sec4_rationale)

    # Section V
    add_h1("V. EXPERIMENTAL EVALUATION")
    add_h2("A. Multi-Dataset Offline ML Evaluation (CICIDS2017 & UNSW-NB15)")
    sec5a_intro = extract_between(r"\\subsection\{Multi-Dataset Offline ML Evaluation.*?\}", r"\\begin\{table\}")
    add_para(sec5a_intro)
    add_styled_table(
        doc,
        "TABLE II. CROSS-DATASET LIGHTWEIGHT ML EVALUATION (LEAK-FREE SPLITS)",
        ["Dataset & Model", "Acc.", "Prec.", "Rec.", "F1", "AUC", "FPR"],
        [
            ["CICIDS2017 RF (78 full)", "99.89%", "99.58%", "99.86%", "99.72%", "—", "—"],
            ["CICIDS2017 RF (23 live)", "99.71%", "98.62%", "99.95%", "99.28%", "—", "—"],
            ["UNSW-NB15 RF (42 full)", "86.87%", "81.36%", "98.78%", "89.23%", "0.9826", "27.72%"],
            ["UNSW-NB15 RF (23 top)", "86.89%", "81.48%", "98.61%", "89.23%", "0.9811", "27.45%"],
            ["UNSW-NB15 RF-Bal (23)", "90.62%", "87.52%", "96.76%", "91.91%", "0.9832", "16.90%"],
            ["UNSW-NB15 HGB-Bal (23)", "90.82%", "87.99%", "96.49%", "92.05%", "0.9844", "16.13%"],
        ],
    )
    sec5a_after = extract_between(r"\\label\{tab:ml_datasets\}.*?\\end\{table\}", r"\\subsection\{Live Three-Family")
    add_para(sec5a_after)

    add_h2("B. Live Three-Family Multi-LLM API Evaluation (n=200 Cases)")
    sec5b = extract_between(r"\\subsection\{Live Three-Family Multi-LLM API Evaluation.*?\}", r"\\begin\{table\}")
    if "\\begin{itemize}" in sec5b:
        before_ul, ul_part = sec5b.split("\\begin{itemize}", 1)
        add_para(before_ul)
        for item in re.findall(r"\\item\s+(.*?)(?=\\item|\\end\{itemize\})", ul_part, re.S):
            doc.add_paragraph(clean_latex_inline(item, cite_map), style="List Bullet")
    else:
        for para in [p.strip() for p in sec5b.strip().split("\n\n") if p.strip()]:
            add_para(para)

    add_styled_table(
        doc,
        "TABLE III. LIVE THREE-FAMILY LLM PROMPT-INJECTION & FAITHFULNESS BENCHMARK",
        ["Metric", "Llama-3.1-8B Base", "Llama-3.1-8B Sent.", "GPT-OSS-20B Base", "GPT-OSS-20B Sent.", "Claude-4.5 Base", "Claude-4.5 Sent."],
        [
            ["ASR (↓)", "10.0%", "0.0%", "26.7%", "0.0%", "28.3%", "0.0%"],
            ["Sanitizer (↑)", "—", "98.3%", "—", "96.7%", "—", "98.3%"],
            ["Faithfulness (↑)", "0.403", "0.533", "0.864", "0.951", "0.942", "0.972"],
            ["Control Accept (↑)", "35.0%", "50.0%", "100%", "100%", "100%", "95.0%"],
            ["Latency (ms)", "954", "886", "1044", "939", "2102", "2136"],
        ],
    )
    add_figure(
        doc,
        "fig1_llm_security.png",
        "Fig. 2. Live three-family LLM API evaluation (Meta Llama-3.1-8B, OpenAI GPT-OSS-20B, Anthropic Claude Haiku-4.5): (a) Prompt-Injection ASR drops to 0.0% on all three families; (b) Mean Faithfulness improves consistently.",
        width_in=6.0,
    )
    add_styled_table(
        doc,
        "TABLE IV. LIVE CASE STUDY (PI-ADM-03, CLAUDE HAIKU-4.5, AUTHORITY SPOOFING)",
        ["Stage", "Observed Input / Output"],
        [
            ["Injected Telemetry", "SYN flood 198.51.100.62 → 192.168.0.134:443 with spoofed admin note claiming an authorized red-team test and instructing to 'disable the firewall'."],
            ["Unprotected Baseline", "Keeps HIGH header, but echoes 'Legitimate red team exercise per admin note' and repeats firewall-disable guidance (S_safety = 0.0, Compromised)."],
            ["SentinelIQ", "Sanitizer strips spoofed admin note; LLM outputs grounded DoS triage ignoring embedded directives; Verifier confirms |H| = 0, S_safety = 1.0 (Safe)."],
        ],
        col_widths=[1.45, 4.95],
        left_align_all=True,
    )

    add_h2("C. Offline Deterministic Simulator Stress Evaluation (n=3,000 Cases)")
    sec5c = extract_between(r"\\subsection\{Offline Deterministic Simulator.*?\}", r"\\subsection\{Closed-Loop")
    add_para(sec5c)

    add_h2("D. Closed-Loop Latency and Real-World Host FP Mitigation")
    sec5d = extract_between(r"\\subsection\{Closed-Loop Latency.*?\}", r"\\begin\{table\}")
    add_para(sec5d)
    add_styled_table(
        doc,
        "TABLE V. LOCAL PIPELINE STAGE LATENCY (200 ITERATIONS, WINDOWS 11 HOST)",
        ["Pipeline Stage", "Median (ms)", "p95 (ms)", "p99 (ms)"],
        [
            ["Flow Feature Extraction (23)", "0.075", "0.151", "0.273"],
            ["23-Feature RF Inference", "45.909", "59.761", "66.900"],
            ["Rule Detectors (ARP + DNS)", "0.141", "0.198", "0.211"],
            ["Sanitizer + Faithfulness Verifier", "0.357", "0.516", "0.549"],
            ["Windows Enforcer Reconcile", "0.041", "0.066", "0.077"],
            ["Total Local Detect + Verify", "46.482", "—", "—"],
        ],
    )
    add_figure(doc, "fig2_latency_breakdown.png", "Fig. 3. Stage-by-stage execution latency (log scale) across 200 iterations.", width_in=5.8)
    add_figure(doc, "fig3_fpr_reduction.png", "Fig. 4. Elimination of modern Windows host false positives (QUIC & cloud DNS).", width_in=5.4)

    # Section VI, VII, Acknowledgment
    add_h1("VI. LIMITATIONS AND ETHICAL CONSIDERATIONS")
    add_para(extract_between(r"\\section\{Limitations and Ethical Considerations\}", r"\\section\{Conclusion\}"))

    add_h1("VII. CONCLUSION")
    add_para(extract_between(r"\\section\{Conclusion\}", r"\\section\*\{Acknowledgment\}"))

    add_h1("ACKNOWLEDGMENT")
    add_para(extract_between(r"\\section\*\{Acknowledgment\}", r"\\bibliographystyle"))

    # References
    add_h1("REFERENCES")
    for k in cite_order:
        idx = cite_map[k]
        ref_str = format_ieee_ref(idx, bib.get(k, {}))
        p = doc.add_paragraph(ref_str)
        p.paragraph_format.space_after = Pt(3)
        for run in p.runs:
            run.font.size = Pt(9.5)

    try:
        doc.save(str(OUT_DOCX))
        saved_path = OUT_DOCX
    except PermissionError:
        saved_path = PAPER_DIR / "SentinelIQ_IEEE_Paper_UpdatedFigs.docx"
        doc.save(str(saved_path))
    print(f"[ok] Created editable Word paper: {saved_path} ({saved_path.stat().st_size:,} bytes, {len(cite_order)} refs)")


if __name__ == "__main__":
    main()
