"""
CyberGuard phishing URL model - training pipeline (design doc Section 9, Table 18).

    python train.py --data data/PhiUSIIL_Phishing_URL_Dataset.csv --trials 25

Steps: clean -> grouped split -> features -> baselines -> LightGBM + Optuna ->
isotonic calibration -> threshold -> single test-set evaluation -> ablation ->
export (ONNX + metadata.json + parity vectors + evaluation report).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import time
from datetime import datetime, timezone
from pathlib import Path

import lightgbm as lgb
import numpy as np
import optuna
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.isotonic import IsotonicRegression
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, average_precision_score, brier_score_loss,
                             confusion_matrix, f1_score, precision_recall_curve,
                             precision_score, recall_score, roc_auc_score)
from sklearn.model_selection import GroupShuffleSplit, StratifiedGroupKFold
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from features import (FEATURE_NAMES, extract, extract_all, fit_fold_stats, model_input, parse_url, registered_domain)

SEED = 42
VERSION = "lgbm-v1"
INPUT = "canonical_url"


def metrics(y, p, thr):
    pred = (p >= thr).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, pred).ravel()
    return {
        "accuracy": round(accuracy_score(y, pred), 4),
        "precision": round(precision_score(y, pred, zero_division=0), 4),
        "recall": round(recall_score(y, pred), 4),
        "f1": round(f1_score(y, pred), 4),
        "roc_auc": round(roc_auc_score(y, p), 4),
        "pr_auc": round(average_precision_score(y, p), 4),
        "brier": round(brier_score_loss(y, p), 4),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
    }


def f1_threshold(y, p):
    prec, rec, thr = precision_recall_curve(y, p)
    f1 = 2 * prec[:-1] * rec[:-1] / np.maximum(prec[:-1] + rec[:-1], 1e-12)
    return float(thr[int(np.argmax(f1))])


def pick_threshold(y, p, min_recall=0.95):
    prec, rec, thr = precision_recall_curve(y, p)
    best = None
    for pr, rc, t in zip(prec[:-1], rec[:-1], thr):
        if rc >= min_recall and (best is None or pr > best[0] or (pr == best[0] and t > best[1])):
            best = (pr, t)
    return float(best[1]) if best else 0.5


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="data/PhiUSIIL_Phishing_URL_Dataset.csv")
    ap.add_argument("--extra", default="data/malicious_urls_dataNN.csv")
    ap.add_argument("--out", default="artifacts")
    ap.add_argument("--trials", type=int, default=60)
    ap.add_argument("--folds", type=int, default=5)
    ap.add_argument("--tune-rows", type=int, default=0, help="subsample of train used for tuning (0 = all)")
    args = ap.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    t0 = time.time()

    # 1 Clean + combine the two datasets ------------------------------------------
    # PhiUSIIL alone has only bare "https://www.<domain>" legitimate URLs, so a second dataset
    # whose legitimate AND phishing URLs have real paths is added (see docs/ML_EVALUATION.md).
    frames = []
    phi = pd.read_csv(args.data, usecols=["URL", "label"])
    frames.append(pd.DataFrame({"URL": phi["URL"].astype(str), "y": 1 - phi["label"], "source": "PhiUSIIL"}))
    if args.extra and Path(args.extra).exists():
        extra = pd.read_csv(args.extra)  # columns: url,label (1 = malicious)
        frames.append(pd.DataFrame({"URL": extra["url"].astype(str), "y": extra["label"].astype(int), "source": "MaliciousURLs"}))
    df = pd.concat(frames, ignore_index=True)
    n_raw = len(df)
    df["URL"] = df["URL"].str.strip()
    df = df[df["URL"] != ""]
    df["canon"] = df["URL"].map(model_input)
    df = df[df["canon"].str.len() > 3]
    conflict = df.groupby("canon")["y"].nunique()
    n_conflict = int((conflict > 1).sum())
    df = df[df["canon"].map(conflict) == 1].drop_duplicates("canon").reset_index(drop=True)
    groups = df["canon"].map(lambda c: registered_domain(parse_url(c).host)).values
    y = df["y"].values.astype(int)
    print(f"rows {n_raw} -> {len(df)} unique canonical URLs ({n_conflict} with conflicting labels dropped); "
          f"phishing share {y.mean():.3f}; by source {df.groupby('source')['y'].agg(['count','mean']).round(3).to_dict()}")

    # 2 Grouped split 70/15/15 ---------------------------------------------------
    gss = GroupShuffleSplit(n_splits=1, test_size=0.30, random_state=SEED)
    tr, rest = next(gss.split(df, y, groups))
    gss2 = GroupShuffleSplit(n_splits=1, test_size=0.50, random_state=SEED)
    va_i, te_i = next(gss2.split(rest, y[rest], groups[rest]))
    va, te = rest[va_i], rest[te_i]
    assert not (set(groups[tr]) & set(groups[te])), "domain leakage between train and test"
    print(f"split train {len(tr)} / val {len(va)} / test {len(te)}")

    # 3 Features (stats from the training fold only) -----------------------------
    stats = fit_fold_stats(df["canon"].values[tr], y[tr])
    X = np.array([extract(c, stats) for c in df["canon"].values], dtype=np.float64).astype(np.float32)
    print(f"features done in {time.time() - t0:.0f}s")

    # 4 Baselines ---------------------------------------------------------------
    lr = make_pipeline(StandardScaler(), LogisticRegression(max_iter=2000, class_weight="balanced"))
    lr.fit(X[tr], y[tr])
    p_lr = lr.predict_proba(X[va])[:, 1]
    rf = RandomForestClassifier(n_estimators=100, n_jobs=-1, random_state=SEED, class_weight="balanced")
    rf.fit(X[tr], y[tr])
    p_rf = rf.predict_proba(X[va])[:, 1]
    baselines = {"logistic_regression": metrics(y[va], p_lr, 0.5),
                 "random_forest": metrics(y[va], p_rf, 0.5)}
    print("baselines (val):", {k: v["f1"] for k, v in baselines.items()})

    # 5 Tune LightGBM with Optuna -----------------------------------------------
    pos_weight = (y[tr] == 0).sum() / max(1, (y[tr] == 1).sum())
    tune_idx = tr
    if args.tune_rows and args.tune_rows < len(tr):
        rng = np.random.default_rng(SEED)
        tune_idx = np.sort(rng.choice(tr, args.tune_rows, replace=False))
    Xt, yt, gt = X[tune_idx], y[tune_idx], groups[tune_idx]

    def objective(trial):
        params = dict(
            objective="binary", verbosity=-1, random_state=SEED, n_jobs=2,
            scale_pos_weight=pos_weight,
            num_leaves=trial.suggest_int("num_leaves", 15, 255),
            learning_rate=trial.suggest_float("learning_rate", 0.01, 0.2, log=True),
            min_child_samples=trial.suggest_int("min_child_samples", 10, 200),
            max_depth=trial.suggest_categorical("max_depth", [-1, 4, 6, 8, 10, 12]),
            feature_fraction=trial.suggest_float("feature_fraction", 0.5, 1.0),
            bagging_fraction=trial.suggest_float("bagging_fraction", 0.5, 1.0),
            bagging_freq=trial.suggest_int("bagging_freq", 1, 7),
            lambda_l1=trial.suggest_float("lambda_l1", 1e-8, 10, log=True),
            lambda_l2=trial.suggest_float("lambda_l2", 1e-8, 10, log=True),
            max_bin=trial.suggest_categorical("max_bin", [63, 127, 255]),
        )
        cv = StratifiedGroupKFold(n_splits=args.folds, shuffle=True, random_state=SEED)
        scores = []
        for step, (a, b) in enumerate(cv.split(Xt, yt, gt)):
            m = lgb.LGBMClassifier(n_estimators=3000, **params)
            m.fit(Xt[a], yt[a], eval_set=[(Xt[b], yt[b])],
                  callbacks=[lgb.early_stopping(100, verbose=False)])
            scores.append(average_precision_score(yt[b], m.predict_proba(Xt[b])[:, 1]))
            trial.report(float(np.mean(scores)), step)
            if trial.should_prune():
                raise optuna.TrialPruned()
        return float(np.mean(scores))

    optuna.logging.set_verbosity(optuna.logging.WARNING)
    study = optuna.create_study(direction="maximize",
                                sampler=optuna.samplers.TPESampler(seed=SEED),
                                pruner=optuna.pruners.MedianPruner(n_warmup_steps=1))
    study.optimize(objective, n_trials=args.trials, show_progress_bar=False)
    best = study.best_params
    print(f"optuna best PR-AUC {study.best_value:.4f} after {len(study.trials)} trials, {time.time() - t0:.0f}s")

    # Refit on the full training fold, early stopping on validation
    final = lgb.LGBMClassifier(n_estimators=3000, objective="binary", verbosity=-1,
                               random_state=SEED, n_jobs=2, scale_pos_weight=pos_weight, **best)
    final.fit(X[tr], y[tr], eval_set=[(X[va], y[va])],
              callbacks=[lgb.early_stopping(100, verbose=False)])
    raw_va = final.predict_proba(X[va])[:, 1]

    # 6 Permutation importance + isotonic calibration (validation) ---------------
    rng = np.random.default_rng(SEED)
    base_ap = average_precision_score(y[va], raw_va)
    importance = {}
    for j, name in enumerate(FEATURE_NAMES):
        Xp = X[va].copy()
        Xp[:, j] = rng.permutation(Xp[:, j])
        importance[name] = round(base_ap - average_precision_score(y[va], final.predict_proba(Xp)[:, 1]), 5)

    iso = IsotonicRegression(out_of_bounds="clip", y_min=0.0, y_max=1.0)
    iso.fit(raw_va, y[va])
    cal_va = iso.predict(raw_va)

    # 7 Threshold ------------------------------------------------------------------
    # Design doc: lowest threshold with recall >= 0.95, then best precision. With the
    # domain-only model that point flags most legitimate domains (precision ~0.3), so it is
    # reported as an operating point and the F1-optimal threshold is stored for the "High" cut.
    threshold_recall95 = pick_threshold(y[va], cal_va, 0.95)
    threshold = f1_threshold(y[va], cal_va)

    # 8 Evaluate once on the held-out test set ------------------------------------
    raw_te = final.predict_proba(X[te])[:, 1]
    cal_te = iso.predict(raw_te)
    test_metrics = metrics(y[te], cal_te, threshold)
    test_metrics_recall95 = metrics(y[te], cal_te, threshold_recall95)
    lr_test = metrics(y[te], lr.predict_proba(X[te])[:, 1], 0.5)
    rf_test = metrics(y[te], rf.predict_proba(X[te])[:, 1], 0.5)
    by_source = {}
    for src in df["source"].unique():
        m = (df["source"].values[te] == src)
        if m.sum() > 100 and len(set(y[te][m])) == 2:
            by_source[src] = metrics(y[te][m], cal_te[m], threshold)

    # Real-world sanity check on hand-picked links (not used for training or tuning)
    sanity_urls = {
        "https://github.com/EemanQAA/cyberguard": 0,
        "https://en.wikipedia.org/wiki/Phishing": 0,
        "https://www.daraz.pk/products/samsung-galaxy-a15-i456.html": 0,
        "https://stackoverflow.com/questions/11227809/why-is-processing-a-sorted-array-faster": 0,
        "https://docs.microsoft.com/en-us/dotnet/core/introduction": 0,
        "https://www.hbl.com/personal/cards": 0,
        "https://www.youtube.com/watch?v=dQw4w9WgXcQ": 0,
        "https://eemanqamar13.atlassian.net/jira/software/projects/SCRUM/boards/1": 0,
        "http://paypa1-secure-login.xyz/verify/account": 1,
        "http://192.168.4.20/hbl/login.php": 1,
        "https://secure-hbl-account-update.com/signin": 1,
        "https://metamask-usa-walet.godaddysites.com/": 1,
        "http://easypaisa-reward.top/claim.php?id=88": 1,
        "https://caseid1008934573489573489.firebaseapp.com/login": 1,
    }
    from features import extract_for_model
    sx = np.array([extract_for_model(u, stats) for u in sanity_urls], dtype=np.float32)
    sp = iso.predict(final.predict_proba(sx)[:, 1])
    sanity = [{"url": u, "label": int(l), "p_phishing": round(float(p), 3)} for (u, l), p in zip(sanity_urls.items(), sp)]
    for r in sanity:
        print(f"  {r['p_phishing']:.3f}  {'PHISH' if r['label'] else 'legit'}  {r['url']}")

    # latency of one-row inference (python side, indicative only)
    t1 = time.perf_counter()
    for i in range(200):
        final.predict_proba(X[te][i:i + 1])
    latency_ms = (time.perf_counter() - t1) / 200 * 1000

    # Ablation: drop the two learned dataset statistics (TLD rate, character probability)
    drop = [FEATURE_NAMES.index("tld_phish_rate"), FEATURE_NAMES.index("char_prob")]
    keep = [i for i in range(len(FEATURE_NAMES)) if i not in drop]
    abl = lgb.LGBMClassifier(n_estimators=3000, objective="binary", verbosity=-1,
                             random_state=SEED, n_jobs=2, scale_pos_weight=pos_weight, **best)
    abl.fit(X[tr][:, keep], y[tr], eval_set=[(X[va][:, keep], y[va])],
            callbacks=[lgb.early_stopping(100, verbose=False)])
    abl_te = abl.predict_proba(X[te][:, keep])[:, 1]
    ablation = {"without_tld_rate_and_char_prob": {"pr_auc": round(average_precision_score(y[te], abl_te), 4),
                                     "f1_at_0.5": round(f1_score(y[te], (abl_te >= 0.5).astype(int)), 4)}}

    # 9 Export ------------------------------------------------------------------
    from onnxmltools import convert_lightgbm
    from onnxmltools.convert.common.data_types import FloatTensorType
    onx = convert_lightgbm(final.booster_, initial_types=[("input", FloatTensorType([None, len(FEATURE_NAMES)]))],
                           zipmap=False, target_opset=15)
    onnx_path = out / "phishing_v1.onnx"
    onnx_path.write_bytes(onx.SerializeToString())

    import onnxruntime as ort
    sess = ort.InferenceSession(str(onnx_path))
    onnx_p = sess.run(["probabilities"], {"input": X[te][:500]})[0][:, 1]
    max_diff = float(np.max(np.abs(onnx_p - raw_te[:500])))
    print(f"onnx vs lightgbm max |diff| = {max_diff:.2e}")

    acceptance = {
        "recall>=0.95": test_metrics["recall"] >= 0.95,
        "precision>=0.93": test_metrics["precision"] >= 0.93,
        "f1>=0.94": test_metrics["f1"] >= 0.94,
        "pr_auc>=0.97": test_metrics["pr_auc"] >= 0.97,
        "brier<=0.05": test_metrics["brier"] <= 0.05,
        "beats_lr_by_2_f1_points": test_metrics["f1"] - lr_test["f1"] >= 0.02,
        "beats_rf": test_metrics["pr_auc"] >= rf_test["pr_auc"],
        "model_size<=5MB": onnx_path.stat().st_size <= 5 * 1024 * 1024,
    }

    metadata = {
        "version": VERSION,
        "algorithm": "LightGBM (Optuna-tuned) + isotonic calibration",
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "feature_names": FEATURE_NAMES,
        "model_input": INPUT,
        "threshold": round(threshold, 6),
        "calibration": {"x": [round(float(v), 8) for v in iso.X_thresholds_],
                        "y": [round(float(v), 8) for v in iso.y_thresholds_]},
        "stats": stats.to_json(),
        "metrics": test_metrics,
        "onnx_sha256": hashlib.sha256(onnx_path.read_bytes()).hexdigest(),
        "dataset": "PhiUSIIL (UCI id 967, CC BY 4.0) + Malicious URL dataset (faizann24, via github.com/bhattsameer/Malicious-URL-Detection-using-Machine-Learning)",
    }
    (out / "metadata.json").write_text(json.dumps(metadata, indent=1))

    # Parity vectors: 1,000 test URLs with the Python feature values
    rng = np.random.default_rng(7)
    pick = rng.choice(te, 1000, replace=False)
    parity = [{"url": df["URL"].values[i], "features": [float(v) for v in X[i]]} for i in pick]
    (out / "parity_vectors.json").write_text(json.dumps(parity))

    report = {
        "rows_raw": n_raw, "unique_urls": int(len(df)), "conflicting_labels_dropped": n_conflict,
        "rows_by_source": {k: int(v) for k, v in df["source"].value_counts().items()},
        "split": {"train": int(len(tr)), "val": int(len(va)), "test": int(len(te))},
        "optuna": {"trials": len(study.trials), "folds": args.folds, "tune_rows": int(len(tune_idx)),
                   "best_cv_pr_auc": round(study.best_value, 4), "best_params": best},
        "best_iteration": int(final.best_iteration_ or 0),
        "baselines_val": baselines, "logistic_regression_test": lr_test, "random_forest_test": rf_test,
        "test_by_source": by_source, "sanity_check": sanity,
        "test": test_metrics, "threshold": threshold,
        "test_at_recall95_threshold": test_metrics_recall95, "threshold_recall95": threshold_recall95,
        "run2_domain_only_model_replaced": {"test": {"roc_auc": 0.781, "pr_auc": 0.632, "precision": 0.593, "recall": 0.521, "f1": 0.555}},
        "run1_full_url_model_rejected": {
            "note": "First run used features of the full URL. Test F1 0.9949, PR-AUC 0.998, but is_https had "
                    "permutation importance 0.21 and every URL with a path scored ~1.0 (e.g. github.com/<repo>, "
                    "en.wikipedia.org/wiki/...), because every legitimate PhiUSIIL URL is a bare https://www home page. "
                    "The model was rejected and replaced by the registered-domain model (design doc 9.3 shortcut check).",
            "test": {"accuracy": 0.9966, "precision": 1.0, "recall": 0.9899, "f1": 0.9949, "pr_auc": 0.998, "brier": 0.0025}},
        "ablation_test": ablation, "permutation_importance_val": importance,
        "onnx_max_abs_diff": max_diff, "python_latency_ms": round(latency_ms, 3),
        "model_size_bytes": onnx_path.stat().st_size, "acceptance": acceptance,
        "minutes": round((time.time() - t0) / 60, 1),
    }
    (out / "evaluation_report.json").write_text(json.dumps(report, indent=1))
    print(json.dumps({"test": test_metrics, "acceptance": acceptance}, indent=1))


if __name__ == "__main__":
    main()
