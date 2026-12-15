namespace CyberGuard.Domain.Enums;

public enum PasswordRating
{
    Weak,
    Fair,
    Strong
}

public enum UrlVerdict
{
    Unknown,
    Safe,
    Phishing
}

/// <summary>
/// Info = system notice (welcome message, etc.), Medium = weak password, High = risky URL
/// or high-severity PII finding (US-23). Stored as int; Info keeps the old "Low" value 0.
/// </summary>
public enum AlertSeverity
{
    Info = 0,
    Medium = 1,
    High = 2
}

public enum AlertStatus
{
    New,
    Read,
    Reviewed
}

public enum ScanSourceType
{
    PasswordCheck,
    UrlScan,
    PiiScan
}

public enum RiskLevel
{
    Low,
    Medium,
    High
}

public static class RiskLevels
{
    /// <summary>Low 0-39, Medium 40-69, High 70-100 (US-11).</summary>
    public static RiskLevel FromScore(int score) => score switch
    {
        >= 70 => RiskLevel.High,
        >= 40 => RiskLevel.Medium,
        _ => RiskLevel.Low
    };
}
