namespace CyberGuard.Domain.Entities;

/// <summary>
/// Tracks which scorer produced a given UrlScan (design doc 9.7, UC-13). "rules-v1" is the
/// heuristics-only fallback; "lgbm-v1" is the trained LightGBM model exported to ONNX.
/// Only one row is active at a time (partial unique index on IsActive).
/// </summary>
public class ModelVersion
{
    public Guid Id { get; set; }
    public string Version { get; set; } = "rules-v1";
    public string Algorithm { get; set; } = "Heuristic rules";
    public double? Threshold { get; set; }
    public string MetricsJson { get; set; } = "{}";
    public string? FileSha256 { get; set; }
    public bool IsActive { get; set; }
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
}
