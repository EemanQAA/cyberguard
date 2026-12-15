using CyberGuard.Application.Abstractions;
using CyberGuard.Application.Common;
using CyberGuard.Application.Features.Alerts;
using CyberGuard.Domain.Entities;
using CyberGuard.Domain.Enums;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Memory;

namespace CyberGuard.Application.Features.PasswordChecks;

/// <summary>
/// Only the summary of the client-side analysis is accepted - there is deliberately no
/// field that could carry the password itself (US-07, NFR-01).
/// </summary>
public record SavePasswordCheckRequest(
    double EntropyBits,
    int Score,
    PasswordRating Rating,
    string LengthBucket,
    bool MatchedCommonOrWordlist,
    bool HasMinLength,
    bool HasUpperAndLower,
    bool HasDigit,
    bool HasSymbol,
    bool NoRepeatedPatterns);

public record PasswordCheckDto(
    Guid Id, double EntropyBits, int Score, PasswordRating Rating, string LengthBucket,
    bool MatchedCommonOrWordlist, bool HasMinLength, bool HasUpperAndLower, bool HasDigit,
    bool HasSymbol, bool NoRepeatedPatterns, DateTimeOffset CheckedAt);

public interface IPasswordCheckService
{
    Task<PasswordCheckDto> SaveAsync(Guid userId, SavePasswordCheckRequest request, CancellationToken ct = default);
    Task<PagedResult<PasswordCheckDto>> ListAsync(Guid userId, int page, int pageSize, CancellationToken ct = default);
    Task<PasswordCheckDto?> GetAsync(Guid userId, Guid id, CancellationToken ct = default);
    Task<bool> DeleteAsync(Guid userId, Guid id, CancellationToken ct = default);
}

public class PasswordCheckService : IPasswordCheckService
{
    private static readonly HashSet<string> Buckets = new() { "<8", "8-11", "12-15", "16-19", "20+" };

    private readonly IApplicationDbContext _db;
    private readonly IAlertService _alerts;
    private readonly IMemoryCache _cache;

    public PasswordCheckService(IApplicationDbContext db, IAlertService alerts, IMemoryCache cache)
    {
        _db = db;
        _alerts = alerts;
        _cache = cache;
    }

    public async Task<PasswordCheckDto> SaveAsync(Guid userId, SavePasswordCheckRequest request, CancellationToken ct = default)
    {
        if (request.EntropyBits is < 0 or > 1000) throw new ValidationException("entropyBits", "Entropy must be between 0 and 1000 bits.");
        if (request.Score is < 0 or > 100) throw new ValidationException("score", "Score must be between 0 and 100.");
        if (!Buckets.Contains(request.LengthBucket ?? "")) throw new ValidationException("lengthBucket", "Unknown length bucket.");
        if (!Enum.IsDefined(request.Rating)) throw new ValidationException("rating", "Unknown rating.");

        var entity = new PasswordCheck
        {
            Id = Guid.NewGuid(),
            UserId = userId,
            EntropyBits = Math.Round(request.EntropyBits, 1),
            Score = request.Score,
            Rating = request.Rating,
            LengthBucket = request.LengthBucket!,
            MatchedCommonOrWordlist = request.MatchedCommonOrWordlist,
            HasMinLength = request.HasMinLength,
            HasUpperAndLower = request.HasUpperAndLower,
            HasDigit = request.HasDigit,
            HasSymbol = request.HasSymbol,
            NoRepeatedPatterns = request.NoRepeatedPatterns,
            CheckedAt = DateTimeOffset.UtcNow
        };

        _db.PasswordChecks.Add(entity);
        await _db.SaveChangesAsync(ct);
        _cache.Remove(CacheKeys.Dashboard(userId));

        // US-23: a Weak password creates a Medium alert.
        if (entity.Rating == PasswordRating.Weak)
        {
            var why = entity.MatchedCommonOrWordlist ? "it matches a common password or a word from your wordlist" : $"it has only {entity.EntropyBits:F0} bits of entropy";
            await _alerts.RaiseAsync(userId, AlertSeverity.Medium,
                $"Weak password checked: {why}. Choose a longer, more random password.",
                ScanSourceType.PasswordCheck, entity.Id, ct);
        }

        return ToDto(entity);
    }

    public async Task<PagedResult<PasswordCheckDto>> ListAsync(Guid userId, int page, int pageSize, CancellationToken ct = default)
    {
        (page, pageSize) = Paging.Normalize(page, pageSize);
        var query = _db.PasswordChecks.AsNoTracking().Where(p => p.UserId == userId);
        var total = await query.CountAsync(ct);
        var items = await query
            .OrderByDescending(p => p.CheckedAt).ThenByDescending(p => p.Id)
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .ToListAsync(ct);

        return new PagedResult<PasswordCheckDto>(items.Select(ToDto).ToList(), page, pageSize, total);
    }

    public async Task<PasswordCheckDto?> GetAsync(Guid userId, Guid id, CancellationToken ct = default)
    {
        var entity = await _db.PasswordChecks.AsNoTracking().FirstOrDefaultAsync(p => p.UserId == userId && p.Id == id, ct);
        return entity is null ? null : ToDto(entity);
    }

    public async Task<bool> DeleteAsync(Guid userId, Guid id, CancellationToken ct = default)
    {
        var entity = await _db.PasswordChecks.FirstOrDefaultAsync(p => p.UserId == userId && p.Id == id, ct);
        if (entity is null) return false;

        _db.PasswordChecks.Remove(entity);
        await _db.SaveChangesAsync(ct);
        _cache.Remove(CacheKeys.Dashboard(userId));
        return true;
    }

    private static PasswordCheckDto ToDto(PasswordCheck p) =>
        new(p.Id, p.EntropyBits, p.Score, p.Rating, p.LengthBucket, p.MatchedCommonOrWordlist,
            p.HasMinLength, p.HasUpperAndLower, p.HasDigit, p.HasSymbol, p.NoRepeatedPatterns, p.CheckedAt);
}
