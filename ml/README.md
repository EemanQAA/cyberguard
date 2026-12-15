# ml/: phishing URL model (owner: Zoya)

| File | Purpose |
|---|---|
| `features.py` | The 24 URL features (design doc Table 17). Mirrors `src/CyberGuard.Domain/Engines/UrlFeatureExtractor.cs` exactly |
| `train.py` | Clean → grouped split → features → baselines → LightGBM with Optuna → isotonic calibration → threshold → test evaluation → ONNX export |
| `requirements.txt` | Python packages |
| `artifacts/` | Output of the last run: `phishing_v1.onnx`, `metadata.json`, `parity_vectors.json`, `evaluation_report.json` |
| `data/` | Put `PhiUSIIL_Phishing_URL_Dataset.csv` here. It is not committed (CC BY 4.0, 56 MB) |

```bash
pip install -r requirements.txt
python train.py --trials 60 --folds 5 --tune-rows 60000
```

To publish a new model:

1. Copy `artifacts/phishing_v1.onnx` and `artifacts/metadata.json` to `src/CyberGuard.Infrastructure/MachineLearning/models/`.
2. Copy `artifacts/parity_vectors.json` to `tests/CyberGuard.UnitTests/TestData/`.
3. Run `dotnet test`. The parity test fails if Python and C# disagree on any feature.

If you change a feature in `features.py`, make the same change in `UrlFeatureExtractor.cs`.

Results and the reasoning behind the design are in `../docs/ML_EVALUATION.md`.
