using CyberGuard.Domain.Enums;

namespace CyberGuard.Domain.Entities;

/// <summary>
/// A saved result of the client-side password analysis engine (CyberGuard.Shared).
/// The password itself never reaches the API - only entropy, score, rating, a length
/// bucket and the rule flags are sent (US-07, NFR-01).
/// </summary>
public class PasswordCheck
{
    public Guid Id { get; set; }
    public Guid UserId { get; set; }
    public double EntropyBits { get; set; }
    public int Score { get; set; }
    public PasswordRating Rating { get; set; }
    public string LengthBucket { get; set; } = "";
    public bool MatchedCommonOrWordlist { get; set; }
    public bool HasMinLength { get; set; }
    public bool HasUpperAndLower { get; set; }
    public bool HasDigit { get; set; }
    public bool HasSymbol { get; set; }
    public bool NoRepeatedPatterns { get; set; }
    public DateTimeOffset CheckedAt { get; set; } = DateTimeOffset.UtcNow;
}
