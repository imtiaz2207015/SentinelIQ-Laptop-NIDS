"""
UNSW-NB15 Second Public NIDS Dataset Evaluation for SentinelIQ.

Evaluates lightweight, TreeSHAP-compatible classifiers on the official UNSW-NB15
train/test split (Moustafa & Slay, IEEE MilCIS 2015) with ZERO test leakage:
  - Categorical encodings (proto, service, state) fitted strictly on train split.
  - Decision thresholds calibrated strictly on an internal 85/15 stratified
    validation split of the training set (official test set untouched until final scoring).

Models benchmarked:
  1. RF (42 full features, default threshold 0.50)
  2. RF (Top-23 features, default threshold 0.50)
  3. RF (Top-23 features, class_weight='balanced' + val-calibrated threshold)
  4. HistGradientBoosting (Top-23 features, class_weight='balanced' + val-calibrated threshold)

Outputs:
  research/results/unsw_nb15_metrics.json
"""

from __future__ import annotations

import json
import time
import urllib.request
from pathlib import Path
from typing import Dict, List, Tuple

import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedShuffleSplit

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
    df_a = pd.read_csv(train_path)
    df_b = pd.read_csv(test_path)
    df_a.columns = [c.strip().lower() for c in df_a.columns]
    df_b.columns = [c.strip().lower() for c in df_b.columns]

    if len(df_a) < len(df_b):
        train_df, test_df = df_b.copy(), df_a.copy()
    else:
        train_df, test_df = df_a.copy(), df_b.copy()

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


def calibrate_threshold_on_train_val(model_factory, X_train: pd.DataFrame, y_train: np.ndarray) -> float:
    """
    Pick probability threshold maximizing Youden's J (TPR - FPR) strictly on an
    internal 85/15 validation split of X_train (zero test-set leakage).
    """
    sss = StratifiedShuffleSplit(n_splits=1, test_size=0.15, random_state=42)
    tr_idx, val_idx = next(sss.split(X_train, y_train))
    clf = model_factory()
    clf.fit(X_train.iloc[tr_idx], y_train[tr_idx])
    val_prob = clf.predict_proba(X_train.iloc[val_idx])[:, 1]
    y_val = y_train[val_idx]

    best_th = 0.50
    best_j = -1.0
    for th in np.linspace(0.50, 0.90, 41):
        pred = (val_prob >= th).astype(int)
        tn, fp, fn, tp = confusion_matrix(y_val, pred).ravel()
        tpr = tp / (tp + fn) if (tp + fn) else 0.0
        fpr = fp / (fp + tn) if (fp + tn) else 0.0
        j = tpr - fpr
        if j > best_j:
            best_j = j
            best_th = float(round(th, 3))
    return best_th


def evaluate_model(
    model_factory,
    X_train: pd.DataFrame,
    y_train: np.ndarray,
    X_test: pd.DataFrame,
    y_test: np.ndarray,
    test_attack_cats: pd.Series,
    threshold: float = 0.50,
    n_latency_iters: int = 200,
):
    t0 = time.perf_counter()
    clf = model_factory()
    clf.fit(X_train, y_train)
    train_seconds = time.perf_counter() - t0

    y_prob = clf.predict_proba(X_test)[:, 1]
    y_pred = (y_prob >= threshold).astype(int)

    tn, fp, fn, tp = confusion_matrix(y_test, y_pred).ravel()
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    fnr = float(fn / (fn + tp)) if (fn + tp) > 0 else 0.0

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

    sample_row = X_test.iloc[[0]]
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
        "decision_threshold": round(float(threshold), 3),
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

    rf_default = lambda: RandomForestClassifier(
        n_estimators=60, max_depth=20, min_samples_leaf=3, n_jobs=-1, random_state=42
    )
    rf_balanced = lambda: RandomForestClassifier(
        n_estimators=60, max_depth=20, min_samples_leaf=3,
        class_weight="balanced", n_jobs=-1, random_state=42
    )
    hgb_balanced = lambda: HistGradientBoostingClassifier(
        max_iter=200, max_depth=12, learning_rate=0.08,
        min_samples_leaf=20, class_weight="balanced", random_state=42
    )

    print("[1/4] RF (42 full features, default threshold 0.50)...")
    clf_full, metrics_full = evaluate_model(rf_default, X_train, y_train, X_test, y_test, test_cats, threshold=0.50)

    importances = pd.Series(clf_full.feature_importances_, index=X_train.columns).sort_values(ascending=False)
    top23_cols = list(importances.head(23).index)
    X_tr23, X_te23 = X_train[top23_cols], X_test[top23_cols]

    print("[2/4] RF (Top-23 features, default threshold 0.50)...")
    _, metrics_top23 = evaluate_model(rf_default, X_tr23, y_train, X_te23, y_test, test_cats, threshold=0.50)

    print("[3/4] RF (Top-23 features, balanced + val-calibrated threshold)...")
    th_rf_bal = calibrate_threshold_on_train_val(rf_balanced, X_tr23, y_train)
    _, metrics_rf_bal = evaluate_model(rf_balanced, X_tr23, y_train, X_te23, y_test, test_cats, threshold=th_rf_bal)

    print("[4/4] HistGradientBoosting (Top-23 features, balanced + val-calibrated threshold)...")
    th_hgb = calibrate_threshold_on_train_val(hgb_balanced, X_tr23, y_train)
    _, metrics_hgb = evaluate_model(hgb_balanced, X_tr23, y_train, X_te23, y_test, test_cats, threshold=th_hgb)

    report = {
        "dataset": "UNSW-NB15 (Official Train/Test Split)",
        "leakage_control": "Categorical encoding and threshold calibration fitted strictly on train / 15% train-val split.",
        "full_42_features": metrics_full,
        "top_23_features": {**metrics_top23, "selected_features": top23_cols},
        "top_23_rf_balanced_calibrated": metrics_rf_bal,
        "top_23_hgb_balanced_calibrated": metrics_hgb,
    }

    RESULTS_PATH.parent.mkdir(parents=True, exist_ok=True)
    RESULTS_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print("\n=== UNSW-NB15 Leak-Free Comparison ===")
    for name, m in [
        ("RF-42 (default 0.50)       ", metrics_full),
        ("RF-23 (default 0.50)       ", metrics_top23),
        (f"RF-23 (bal, th={th_rf_bal:.2f})      ", metrics_rf_bal),
        (f"HGB-23 (bal, th={th_hgb:.2f})     ", metrics_hgb),
    ]:
        print(
            f"  {name}: Acc={m['accuracy']*100:.2f}% | Prec={m['precision']*100:.2f}% | "
            f"Rec={m['recall']*100:.2f}% | F1={m['f1_attack']*100:.2f}% | "
            f"MacroF1={m['f1_macro']*100:.2f}% | AUC={m['roc_auc']:.4f} | "
            f"FPR={m['fpr']*100:.2f}% | Med={m['single_flow_latency_ms']['median']:.2f}ms"
        )


if __name__ == "__main__":
    main()
