# Phishing URL model: evaluation report

Owner: Zoya Khalid (ML training), Maha Amber (C# integration). Design doc Section 9.

Re-create every number here with `cd ml && python train.py --trials 60 --folds 5 --tune-rows 60000`.
That command reads the dataset, trains the model and writes `ml/artifacts/`. A run takes about 10 minutes on a laptop CPU.

## 1. Data

| Item | Value |
|---|---|
| Dataset | PhiUSIIL Phishing URL Dataset, UCI id 967, CC BY 4.0 (Prasad & Chandra, 2023) |
| Rows in the file | 235,795 URLs |
| After cleaning | 171,339 unique registered domains (243 domains with both labels were dropped) |
| Phishing share | 25.1% |
| Split | 70 / 15 / 15, grouped by registered domain: train 119,937, validation 25,701, test 25,701 |
| Leakage check | The script asserts that no domain appears in both the training and test sets |

## 2. The shortcut problem and what we changed (design doc 9.3)

**First run (rejected).** We computed the 24 features on the full URL, as the design doc planned. On paper the test results were excellent: F1 0.995, PR-AUC 0.998, precision 1.00, recall 0.99.

The shortcut check showed why. In PhiUSIIL, **every legitimate URL is a bare `https://www.<domain>` home page**: 100% use https, 100% use www, and none has a path. The model had learned "a URL with a path is phishing". For example:

- `is_https` had permutation importance 0.21, more than every other feature combined.
- Real links such as `https://github.com/EemanQAA/cyberguard`, `https://en.wikipedia.org/wiki/Phishing` and `https://docs.microsoft.com/en-us/dotnet/` all scored about 100% phishing.

A model like that looks perfect in the notebook and is useless in the app, so we did not ship it.

**Final model.** The model now scores only the registered domain: `https://login.paypal.com.evil.co.uk/x?y=1` becomes `evil.co.uk`. Both `ml/features.py` (`model_input`) and `UrlFeatureExtractor.ModelInput` apply this step, so training and serving use the same input. The heuristic rules carry 40% of the hybrid score, and they judge the parts of the URL that the dataset cannot teach: the scheme, the @ trick, subdomains, the path, keywords, the port, shorteners and free hosting.

We kept the 24-feature specification of Table 17 unchanged so the Python and C# code stay in step. Features that are constant for a bare domain (path, query, https, port and so on) get zero importance, as the importance table below shows.

## 3. Pipeline (Table 18)

1. Clean the data, flip the labels so that 1 means phishing, and collapse it to one row per domain.
2. Split 70 / 15 / 15 with GroupShuffleSplit, grouped by domain.
3. Compute the 24 features. The TLD phishing rate and character probabilities come from the training fold only.
4. Train two baselines: logistic regression (scaled, class-balanced) and a random forest with 200 trees.
5. Tune LightGBM with Optuna: 60 TPE trials, MedianPruner, 5-fold StratifiedGroupKFold on 60,000 training rows, with mean PR-AUC as the objective. The best cross-validated PR-AUC was 0.653.
6. Refit on the full training fold with early stopping on validation (best iteration 44), then measure permutation importance and fit isotonic calibration on validation.
7. Pick the threshold on validation (see section 5).
8. Evaluate once on the test set, then run the ablation.
9. Export: ONNX (opset 15, 294 KB), `metadata.json` (threshold, calibration table, fold statistics, SHA-256) and 1,000 parity vectors. ONNX and LightGBM agree to within 1.3e-7.

## 4. Results on the held-out test set (25,701 domains)

| Model | ROC-AUC | PR-AUC | Precision | Recall | F1 | Brier |
|---|---|---|---|---|---|---|
| Logistic regression (threshold 0.5) | 0.773 | 0.635 | 0.556 | 0.518 | 0.536 | 0.178 |
| **LightGBM + isotonic (threshold 0.326, shipped)** | **0.781** | **0.632** | **0.593** | **0.521** | **0.555** | **0.137** |
| LightGBM at the recall ≥ 0.95 threshold (0.082) | 0.781 | 0.632 | 0.305 | 0.952 | 0.462 | 0.137 |
| First run, full URL (rejected, shortcut) | 0.998 | 0.998 | 1.000 | 0.990 | 0.995 | 0.003 |

Confusion matrix of the shipped model: 16,937 true negatives, 2,313 false positives, 3,088 false negatives and 3,363 true positives.

Ablation: without the two learned statistics (TLD phishing rate and character probability), PR-AUC falls to 0.477. The TLD and the character mix of the domain carry most of the signal.

The top permutation importances, measured as the drop in validation PR-AUC, are:

| Feature | Drop in PR-AUC |
|---|---|
| `tld_phish_rate` | 0.289 |
| `char_prob` | 0.029 |
| `num_hyphens` | 0.014 |
| `digit_ratio` | 0.013 |
| `char_continuation` | 0.010 |
| `keyword_hits` | 0.006 |

Indicative inference latency is 0.9 ms per URL in Python. In .NET, the ONNX Runtime session is created once and reused.

## 5. Acceptance targets (Table 20): honest status

| Target | Result | Met? |
|---|---|---|
| Recall ≥ 0.95 | 0.952, but only at threshold 0.082, where precision drops to 0.305 | Only at that threshold |
| Precision ≥ 0.93 | 0.593 | No |
| F1 ≥ 0.94 | 0.555 | No |
| PR-AUC ≥ 0.97 | 0.632 | No |
| Brier ≤ 0.05 | 0.137 | No |
| Beat logistic regression by 2 F1 points | +1.8 points (0.555 vs 0.536) | No, but close |
| Model file ≤ 5 MB | 294 KB | Yes |

The targets in Table 20 were written before the data was explored. A model that scores the domain name alone cannot reach them on PhiUSIIL. The only model that did reach them was the shortcut model, which failed on real links.

We therefore chose the following:

- **Threshold.** Using the "recall ≥ 0.95" threshold would flag about 73% of legitimate domains, so the stored threshold is the F1-optimal one. The recall-0.95 point is still reported above.
- **Hybrid score.** The rules supply the precision. A link only becomes High (70 or more) when the domain looks phishy and the rules find concrete signs. For example, `http://paypa1-secure-login.xyz/verify` scores 78, while `https://github.com/EemanQAA/cyberguard` scores 25.
- **Weighting.** The 60/40 weights stay in configuration (`Scoring:MlWeight`), so they can be changed without a code change.

## 6. How to improve it (future work)

- Add legitimate URLs that have real paths, from a crawl of popular sites, so the full-URL model can be trained without the shortcut.
- Collect the users' reviewed "Safe" or "Phishing" verdicts (UC-12, stored on `UrlScans.Verdict`) and add them to the next training round.
- Add domain-age and certificate features from WHOIS and certificate-transparency logs. These are known to work well, but they need network lookups.
