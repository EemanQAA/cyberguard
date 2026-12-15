using CyberGuard.Domain.Enums;

namespace CyberGuard.Domain.Entities;

/// <summary>
/// A phishing-URL scan result. RiskScore is the final 0-100 hybrid score
/// (Low 0-39, Medium 40-69, High 70-100). HeuristicScore and MlProbability are kept so the
/// report can explain how the score was built. The server never fetches the URL itself.
/// </summary>
public class UrlScan
{
    public Guid Id { get; set; }
    public Guid UserId { get; set; }
    public string Url { get; set; } = default!;
    public int RiskScore { get; set; }
    public int HeuristicScore { get; set; }
    public double? MlProbability { get; set; }
    public bool RulesOnly { get; set; }
    public string ReasonsJson { get; set; } = "[]";
    public UrlVerdict Verdict { get; set; } = UrlVerdict.Unknown;
    public DateTimeOffset? VerdictAt { get; set; }
    public Guid ModelVersionId { get; set; }
    public Guid? IpGeolocationId { get; set; }
    public DateTimeOffset ScannedAt { get; set; } = DateTimeOffset.UtcNow;

    public RiskLevel RiskLevel => RiskLevels.FromScore(RiskScore);

    public void SetVerdict(UrlVerdict verdict)
    {
        if (verdict == UrlVerdict.Unknown)
        {
            throw new InvalidOperationException("A verdict must be Safe or Phishing.");
        }

        Verdict = verdict;
        VerdictAt = DateTimeOffset.UtcNow;
    }
}
