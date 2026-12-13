"""
UNSW-NB15 Second Public NIDS Dataset Evaluation for SentinelIQ.

Evaluates the exact lightweight Random Forest architecture used in SentinelIQ
(n_estimators=60, max_depth=20, min_samples_leaf=3) on the official UNSW-NB15
train/test split (Moustafa & Slay, IEEE MilCIS 2015), testing both:
  1. Full feature set (42 flow features)
  2. Top-23 SHAP/Gini-selected lightweight feature set (matching our 23-feature
     CICIDS2017 host-sensor footprint)

Outputs:
  research/results/unsw_nb15_metrics.json
"""

from __future__ import annotations

import json
import os
import time
import urllib.request
from pathlib import Path
from typing import Dict, List, Tuple

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
DATASET_DIR = REPO_ROOT / "research" / "datasets" / "unsw_nb15"
RESULTS_PATH = REPO_ROOT / "research" / "results" / "unsw_nb15_metrics.json"

MIRRORS = {
    "train": [
        "https://raw.githubusercontent.com/Nir-J/ML-Projects/master/UNSW-Network_Packet_Classification/UNSW_NB15_training-set.csv",
        "https://huggingface.co/datasets/Mouwiya/UNSW-NB15/resolve/main/UNSW_NB15_training-set.csv",
    ],
    "test": [
        "https://raw.githubusercontent.com/Nir-J/ML-Projects/master/UNSW-Network_Packet_Classification/UNSW_NB15_testing-set.csv",
        "https://huggingface.co/datasets/Mouwiya/UNSW-NB15/resolve/main/UNSW_NB15_testing-set.csv",
    ],
}

CATEGORICAL_COLS = ["proto", "service", "state"]
DROP_COLS = ["id", "attack_cat", "label"]


def download_file(urls: List[str], dest: Path) -> None:
    if dest.exists() and dest.stat().st_size > 100_000:
        print(f"[cache] Using existing {dest.name} ({dest.stat().st_size:,} bytes)")
        return
    dest.parent.mkdir(parents=True, exist_ok=True)
    last_err = None
    for url in urls:
        try:
            print(f"[download] Fetching {dest.name} from {url} ...")
            req = urllib.request.Request(url, headers={"User-Agent": "SentinelIQ-Research/1.0"})
            with urllib.request.urlopen(req, timeout=60) as resp, open(dest, "wb") as fh:
                fh.write(resp.read())
            if dest.stat().st_size > 100_000:
                print(f"[ok] Saved {dest.name} ({dest.stat().st_size:,} bytes)")
                return
        except Exception as exc:
            last_err = exc
            print(f"[warn] Mirror failed ({url}): {exc}")
    raise RuntimeError(f"Failed to download {dest.name}: {last_err}")


def load_and_preprocess(
    train_path: Path, test_path: Path
) -> Tuple[pd.DataFrame, np.ndarray, pd.DataFrame, np.ndarray, pd.Series]:
    # Note: Official UNSW-NB15 CSV naming in some mirrors swaps training/testing row counts
    # (175,341 is the official larger training split; 82,332 is the official testing split).
    df_a = pd.read_csv(train_path)
    df_b = pd.read_csv(test_path)

    # Normalize column names
    df_a.columns = [c.strip().lower() for c in df_a.columns]
    df_b.columns = [c.strip().lower() for c in df_b.columns]

    # Ensure larger split (175,341 rows) is used for training and smaller (82,332) for testing
    if len(df_a) < len(df_b):
        print(
            f"[info] Mirror has swapped split sizes ({len(df_a)} vs {len(df_b)}); "
            "using standard 175,341-row train / 82,332-row test orientation."
        )
        train_df, test_df = df_b.copy(), df_a.copy()
    else:
        train_df, test_df = df_a.copy(), df_b.copy()

    # Fit categorical mappings strictly on train_df (zero test leakage)
    for col in CATEGORICAL_COLS:
        if col in train_df.columns:
            cats = sorted(train_df[col].astype(str).unique())
            mapping = {v: idx for idx, v in enumerate(cats)}
            train_df[col] = train_df[col].astype(str).map(mapping).fillna(-1).astype(np.int32)
            test_df[col] = test_df[col].astype(str).map(mapping).fillna(-1).astype(np.int32)

    feature_cols = [c for c in train_df.columns if c not in DROP_COLS]
    X_train = (
        train_df[feature_cols]
        .replace([np.inf, -np.inf], np.nan)
        .fillna(0.0)
        .astype(np.float32)
    )
    X_test = (
        test_df[feature_cols]
        .replace([np.inf, -np.inf], np.nan)
        .fillna(0.0)
        .astype(np.float32)
    )
    y_train = train_df["label"].astype(int).to_numpy()
    y_test = test_df["label"].astype(int).to_numpy()
    test_attack_cats = (
        test_df["attack_cat"].astype(str).str.strip()
        if "attack_cat" in test_df.columns
        else pd.Series(["Unknown"] * len(test_df))
    )
    return X_train, y_train, X_test, y_test, test_attack_cats


def evaluate_rf(
    X_train: pd.DataFrame,
    y_train: np.ndarray,
    X_test: pd.DataFrame,
    y_test: np.ndarray,
    test_attack_cats: pd.Series,
    n_latency_iters: int = 200,
) -> Tuple[RandomForestClassifier, Dict]:
    t0 = time.perf_counter()
    clf = RandomForestClassifier(
        n_estimators=60,
        max_depth=20,
        min_samples_leaf=3,
        n_jobs=-1,
        random_state=42,
    )
    clf.fit(X_train, y_train)
    train_seconds = time.perf_counter() - t0

    y_pred = clf.predict(X_test)
    y_prob = clf.predict_proba(X_test)[:, 1]

    tn, fp, fn, tp = confusion_matrix(y_test, y_pred).ravel()
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    fnr = float(fn / (fn + tp)) if (fn + tp) > 0 else 0.0

    # Per-attack-category recall
    per_cat: Dict[str, Dict[str, float]] = {}
    for cat in sorted(test_attack_cats.unique()):
        mask = (test_attack_cats == cat).to_numpy()
        count = int(mask.sum())
        if count == 0:
            continue
        if cat.lower() == "normal":
            specificity = float((y_pred[mask] == 0).mean())
            per_cat[cat] = {
                "count": count,
                "true_negative_rate": round(specificity, 4),
                "false_positive_rate": round(1.0 - specificity, 4),
            }
        else:
            rec = float((y_pred[mask] == 1).mean())
            per_cat[cat] = {
                "count": count,
                "detection_rate_recall": round(rec, 4),
            }

    # Single-flow inference latency (matching live sensor single-flow predict_proba)
    sample_row = X_test.iloc[[0]]
    # Warm-up
    for _ in range(10):
        clf.predict_proba(sample_row)
    lat_ms: List[float] = []
    for i in range(n_latency_iters):
        row = X_test.iloc[[i % len(X_test)]]
        s = time.perf_counter()
        clf.predict_proba(row)
        lat_ms.append((time.perf_counter() - s) * 1000.0)

    metrics = {
        "n_features": int(X_train.shape[1]),
        "train_rows": int(len(X_train)),
        "test_rows": int(len(X_test)),
        "train_seconds": round(train_seconds, 2),
        "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
        "precision": round(float(precision_score(y_test, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_test, y_pred, zero_division=0)), 4),
        "f1_attack": round(float(f1_score(y_test, y_pred, zero_division=0)), 4),
        "f1_macro": round(float(f1_score(y_test, y_pred, average="macro", zero_division=0)), 4),
        "f1_weighted": round(float(f1_score(y_test, y_pred, average="weighted", zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_test, y_prob)), 4),
        "fpr": round(fpr, 4),
        "fnr": round(fnr, 4),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "single_flow_latency_ms": {
            "median": round(float(np.median(lat_ms)), 3),
            "p95": round(float(np.percentile(lat_ms, 95)), 3),
            "p99": round(float(np.percentile(lat_ms, 99)), 3),
        },
        "per_category": per_cat,
    }
    return clf, metrics


def main() -> None:
    train_csv = DATASET_DIR / "UNSW_NB15_training-set.csv"
    test_csv = DATASET_DIR / "UNSW_NB15_testing-set.csv"

    download_file(MIRRORS["train"], train_csv)
    download_file(MIRRORS["test"], test_csv)

    X_train, y_train, X_test, y_test, test_cats = load_and_preprocess(train_csv, test_csv)
    print(
        f"[data] Train={X_train.shape} (attack={int(y_train.sum())}, normal={int((y_train==0).sum())}) | "
        f"Test={X_test.shape} (attack={int(y_test.sum())}, normal={int((y_test==0).sum())})"
    )

    print("[eval] Training lightweight RF (60 trees, max_depth=20, min_samples_leaf=3) on full 42 features...")
    clf_full, metrics_full = evaluate_rf(X_train, y_train, X_test, y_test, test_cats)

    # Top-23 feature selection (matching SentinelIQ's 23-feature lightweight host footprint)
    importances = pd.Series(clf_full.feature_importances_, index=X_train.columns).sort_values(ascending=False)
    top23_cols = list(importances.head(23).index)
    print(f"[eval] Retraining lightweight RF on Top-23 selected features: {top23_cols[:8]} ...")
    _, metrics_top23 = evaluate_rf(
        X_train[top23_cols], y_train, X_test[top23_cols], y_test, test_cats
    )

    report = {
        "dataset": "UNSW-NB15 (Official Train/Test Split)",
        "model_config": {
            "algorithm": "RandomForestClassifier",
            "n_estimators": 60,
            "max_depth": 20,
            "min_samples_leaf": 3,
            "random_state": 42,
        },
        "full_42_features": metrics_full,
        "top_23_features": {
            **metrics_top23,
            "selected_features": top23_cols,
        },
    }

    RESULTS_PATH.parent.mkdir(parents=True, exist_ok=True)
    RESULTS_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"\n[done] Saved UNSW-NB15 results to {RESULTS_PATH}")
    print(
        f"  Full-42 : Acc={metrics_full['accuracy']:.4f} | Prec={metrics_full['precision']:.4f} | "
        f"Rec={metrics_full['recall']:.4f} | F1={metrics_full['f1_attack']:.4f} | "
        f"AUC={metrics_full['roc_auc']:.4f} | FPR={metrics_full['fpr']:.4f}"
    )
    print(
        f"  Top-23  : Acc={metrics_top23['accuracy']:.4f} | Prec={metrics_top23['precision']:.4f} | "
        f"Rec={metrics_top23['recall']:.4f} | F1={metrics_top23['f1_attack']:.4f} | "
        f"AUC={metrics_top23['roc_auc']:.4f} | FPR={metrics_top23['fpr']:.4f}"
    )


if __name__ == "__main__":
    main()
