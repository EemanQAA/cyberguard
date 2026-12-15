namespace CyberGuard.Domain.Entities;

/// <summary>
/// A user's custom "weak password" word (names, city, pet...) that the client-side
/// password checker flags (US-09). Unique per (UserId, lower(Word)).
/// </summary>
public class WordlistEntry
{
    public static readonly IReadOnlyList<string> Categories =
        new[] { "Name", "Family", "Pet", "Place", "Date", "Sport", "Brand", "Other" };

    public Guid Id { get; set; }
    public Guid UserId { get; set; }
    public string Word { get; set; } = default!;
    public string? Category { get; set; }
    public DateTimeOffset AddedAt { get; set; } = DateTimeOffset.UtcNow;
}
