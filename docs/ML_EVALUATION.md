# Phishing URL model: evaluation report

Owner: Zoya Khalid (ML training), Maha Amber (C# integration). Design doc Section 9.

To reproduce every number here, run `cd ml && python train.py --trials 30 --folds 3 --tune-rows 60000` (about 35 minutes on a laptop CPU).

## 1. Summary

| Version | Data | Test F1 | Test ROC-AUC | Works on real links? |
|---|---|---|---|---|
| Run 1 (rejected) | PhiUSIIL, full URL | 0.995 | 0.998 | **No**: every link with a path scored ~100% phishing |
| Run 2 (replaced) | PhiUSIIL, domain only | 0.555 | 0.781 | Partly |
| **Run 3 (shipped, `lgbm-v1`)** | **PhiUSIIL + Malicious URLs dataset, canonical URL** | **0.739** | **0.931** | **Yes**: 13 of 14 hand-picked links correct |

## 2. Why the first model was rejected (the shortcut)

In PhiUSIIL, **every legitimate URL is a bare `https://www.<domain>` home page**: 100% use https, 100% use www, and none has a path. Run 1 used the full URL and looked perfect (F1 0.995). But it had only learned "a URL with a path is phishing":

- `is_https` alone carried more importance than every other feature combined.
- Real pages such as `github.com/EemanQAA/cyberguard` and `en.wikipedia.org/wiki/Phishing` scored about 100% phishing.

The design doc (9.3) asks for this shortcut check, and Run 1 failed it.

## 3. The fix: a second dataset and a canonical URL

1. **More realistic data.** We added the public Malicious URL dataset, 388,000 URLs from github.com/bhattsameer/Malicious-URL-Detection-using-Machine-Learning. Here 87% of legitimate URLs and 98% of malicious URLs have a real path. Both datasets supply both classes, so the model cannot learn "which dataset is this row from".
2. **Canonical URL.** Before computing features, the scheme and a leading `www.` are removed, the host is lower-cased, and the fragment and a lone trailing `/` are dropped. For example, `HTTPS://www.Example.com/a?x=1#top` becomes `example.com/a?x=1`. This removes the remaining https/www shortcut; the heuristic rules (40% of the final score) still judge the scheme. The same step is coded in `ml/features.py` (`model_input`) and `UrlFeatureExtractor.ModelInput`, and the parity test checks that they agree.

## 4. Data and pipeline

| Item | Value |
|---|---|
| Rows | 624,242 URLs; 613,417 unique after canonicalisation (50 with conflicting labels dropped) |
| Sources | PhiUSIIL 232,243 (42% phishing) + Malicious URLs 381,174 (10% malicious) |
| Overall phishing share | 21.9% |
| Split | 70 / 15 / 15, grouped by registered domain (no domain in both training and test): 436,898 / 84,816 / 91,703 |
| Features | The 24 URL features of design doc Table 17, on the canonical URL; TLD rate and character probabilities come from the training fold only |
| Baselines | Logistic regression (scaled, class-balanced); random forest (100 trees) |
| Model | LightGBM, tuned with Optuna (30 TPE trials, MedianPruner, 3-fold StratifiedGroupKFold on 60,000 rows, PR-AUC objective); best CV PR-AUC 0.818; refit on the full training fold with early stopping (best iteration 2,184) |
| Calibration | Isotonic regression on the validation set |
| Threshold | 0.433 (F1-optimal on validation) |
| Export | ONNX (opset 15, 7.8 MB); ONNX and LightGBM agree to within 7e-7 |

## 5. Results on the held-out test set (91,703 URLs)

| Model | ROC-AUC | PR-AUC | Precision | Recall | F1 | Brier |
|---|---|---|---|---|---|---|
| Logistic regression | 0.864 | 0.747 | 0.588 | 0.679 | 0.630 | 0.129 |
| Random forest | 0.890 | 0.763 | 0.638 | 0.745 | 0.687 | 0.101 |
| **LightGBM + isotonic (shipped)** | **0.931** | **0.836** | **0.758** | **0.722** | **0.739** | **0.072** |

The shipped model beats logistic regression by 10.9 F1 points and the random forest by 5.2.

- **Accuracy:** 0.900.
- **Confusion matrix:** 69,517 true negatives, 4,148 false positives, 5,024 false negatives, 13,014 true positives.
- **Recall-first operating point:** at threshold 0.109, recall reaches 0.933, with precision 0.410.

**By source:**

| Source | Precision | Recall | F1 | ROC-AUC |
|---|---|---|---|---|
| PhiUSIIL | 0.917 | 0.695 | 0.791 | 0.894 |
| Malicious URLs | 0.577 | 0.775 | 0.662 | 0.946 |

**Ablation:** without the two learned statistics (TLD rate and character probability), PR-AUC drops from 0.836 to 0.755.

**Top permutation importances**, as the drop in validation PR-AUC:

| Feature | Drop in PR-AUC |
|---|---|
| `tld_phish_rate` | 0.194 |
| `char_prob` | 0.058 |
| `path_length` | 0.056 |
| `num_subdomains` | 0.051 |
| `digit_ratio` | 0.050 |
| `path_segments` | 0.042 |

Path features now carry real signal, because both classes have paths.

## 6. Real-world check (14 hand-picked links, not used in training)

| URL | Truth | Model (calibrated) |
|---|---|---|
| github.com/EemanQAA/cyberguard | legit | 0.002 |
| en.wikipedia.org/wiki/Phishing | legit | 0.007 |
| daraz.pk/products/samsung-galaxy-a15-i456.html | legit | 0.014 |
| stackoverflow.com/questions/11227809/... | legit | 0.002 |
| docs.microsoft.com/en-us/dotnet/core/introduction | legit | 0.033 |
| hbl.com/personal/cards | legit | 0.002 |
| youtube.com/watch?v=... | legit | 0.001 |
| eemanqamar13.atlassian.net/jira/software/projects/... | legit | 0.681 (wrong) |
| paypa1-secure-login.xyz/verify/account | phishing | 1.000 |
| 192.168.4.20/hbl/login.php | phishing | 0.998 |
| secure-hbl-account-update.com/signin | phishing | 0.998 |
| metamask-usa-walet.godaddysites.com | phishing | 0.954 |
| easypaisa-reward.top/claim.php?id=88 | phishing | 0.998 |
| caseid1008934573489573489.firebaseapp.com/login | phishing | 0.998 |

The one miss is a long, digit-heavy path on a company subdomain. In the app, the hybrid score keeps it at Medium, not High, because the rules find no phishing signs.

## 7. Acceptance targets (design doc Table 20)

| Target | Result | Met? |
|---|---|---|
| Recall ≥ 0.95 | 0.933 at the recall-first threshold | Close |
| Precision ≥ 0.93 | 0.758 overall, 0.917 on PhiUSIIL | No |
| F1 ≥ 0.94 | 0.739 | No |
| PR-AUC ≥ 0.97 | 0.836 | No |
| Brier ≤ 0.05 | 0.072 | No |
| Beat logistic regression by 2 F1 points | +10.9 | Yes |
| Model file ≤ 5 MB | 7.8 MB | No (2,184 trees; loads once at start-up) |

The Table 20 targets came from published PhiUSIIL results, and those results rely on the shortcut shown above. On a harder, realistic test set where both classes have paths, this model is the honest best. It is also clearly better than both baselines.

In the app, the hybrid score `0.6 × model + 0.4 × rules` adds precision. A link is High (70 or more) only when the model and the rules agree, for example `paypa1-secure-login.xyz` scores 78 and `github.com/...` scores 0.

## 8. Future work

- Feed the users' "Safe" and "Phishing" verdicts (UC-12) back into training.
- Add domain-age and TLS-certificate features (WHOIS, certificate transparency).
- Use a smaller tree budget, or distil the model, to get it under 5 MB.
