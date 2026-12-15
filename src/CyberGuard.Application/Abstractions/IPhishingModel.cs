using CyberGuard.Domain.Engines;

namespace CyberGuard.Application.Abstractions;

/// <summary>
/// Port for the phishing-URL model (design doc 9.7). Implemented by OnnxPhishingModel
/// (ONNX Runtime) or by HeuristicOnlyModel, the null object used when the model file is
/// missing - then <see cref="IsAvailable"/> is false and scans are labelled "rules only".
/// </summary>
public interface IPhishingModel
{
    string Version { get; }
    string Algorithm { get; }
    bool IsAvailable { get; }
    double? Threshold { get; }
    string MetricsJson { get; }
    string? FileSha256 { get; }
    UrlFeatureStats Stats { get; }

    /// <summary>Calibrated probability (0-1) that the URL is phishing.</summary>
    double Predict(float[] features);
}

/// <summary>Weights of the hybrid score: risk = min(100, round(MlWeight*100p + (1-MlWeight)*H) + B).</summary>
public class ScoringOptions
{
    public const string SectionName = "Scoring";
    public double MlWeight { get; set; } = 0.6;
    public int BrandCountryMismatchBonus { get; set; } = 10;
    public int HighRiskAlertThreshold { get; set; } = 70;
}
