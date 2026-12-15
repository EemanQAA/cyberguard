using CyberGuard.Domain.Enums;

namespace CyberGuard.Domain.Entities;

/// <summary>
/// A PII/secret-leak scan result. The pasted text itself is analysed in memory and
/// discarded - only the masked findings (as JSON: type, masked value, line, severity)
/// are ever persisted (US-17, US-18, NFR-02).
/// </summary>
public class PiiScan
{
    public Guid Id { get; set; }
    public Guid UserId { get; set; }
    public string? SourceLabel { get; set; }
    public string MaskedFindingsJson { get; set; } = "[]";
    public int FindingCount { get; set; }
    public RiskLevel RiskLevel { get; set; } = RiskLevel.Low;
    public int CharacterCount { get; set; }
    public DateTimeOffset ScannedAt { get; set; } = DateTimeOffset.UtcNow;
}
