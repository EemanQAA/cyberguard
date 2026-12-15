using System.Text.Json;
using CyberGuard.Application.Abstractions;
using CyberGuard.Application.Common;
using CyberGuard.Application.Features.Alerts;
using CyberGuard.Domain.Engines;
using CyberGuard.Domain.Entities;
using CyberGuard.Domain.Enums;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Memory;

namespace CyberGuard.Application.Features.PiiScans;

public record ScanTextRequest(string Text, string? SourceLabel);
public record PiiFindingDto(string Type, string Masked, int Line, PiiSeverity Severity);
public record PiiScanDto(
    Guid Id, string? SourceLabel, int FindingCount, RiskLevel RiskLevel, int CharacterCount,
    IReadOnlyList<PiiFindingDto> Findings, DateTimeOffset ScannedAt);
public record PiiScanListItemDto(Guid Id, string? SourceLabel, int FindingCount, RiskLevel RiskLevel, DateTimeOffset ScannedAt);

public interface IPiiScanService
{
    Task<PiiScanDto> ScanAsync(Guid userId, ScanTextRequest request, CancellationToken ct = default);
    Task<PagedResult<PiiScanListItemDto>> ListAsync(Guid userId, int page, int pageSize, CancellationToken ct = default);
    Task<PiiScanDto?> GetAsync(Guid userId, Guid id, CancellationToken ct = default);
    Task<bool> DeleteAsync(Guid userId, Guid id, CancellationToken ct = default);
}

/// <summary>
/// UC-06. The raw pasted text lives only in this method's call stack: it is scanned, the
/// findings are masked, and only the masked findings are passed to the database. Request
/// body logging is off for this endpoint and the text is never logged (NFR-02).
/// </summary>
public class PiiScanService : IPiiScanService
{
    private readonly IApplicationDbContext _db;
    private readonly IAlertService _alerts;
    private readonly IMemoryCache _cache;

    public PiiScanService(IApplicationDbContext db, IAlertService alerts, IMemoryCache cache)
    {
        _db = db;
        _alerts = alerts;
        _cache = cache;
    }

    public async Task<PiiScanDto> ScanAsync(Guid userId, ScanTextRequest request, CancellationToken ct = default)
    {
        var text = request.Text ?? "";
        if (string.IsNullOrWhiteSpace(text)) throw new ValidationException("text", "Paste some text or code to scan.");
        if (text.Length > PiiDetector.MaxTextLength) throw new ValidationException("text", "The text is larger than 100 KB. Please shorten it.");
        var label = Guard.Text(request.SourceLabel, "sourceLabel", 0, 100, required: false);

        var findings = PiiDetector.Scan(text);
        var risk = PiiDetector.RiskOf(findings);

        var entity = new PiiScan
        {
            Id = Guid.NewGuid(),
            UserId = userId,
            SourceLabel = label.Length == 0 ? null : label,
            FindingCount = findings.Count,
            RiskLevel = risk,
            CharacterCount = text.Length,
            MaskedFindingsJson = JsonSerializer.Serialize(findings.Select(f => new PiiFindingDto(f.Type, f.Masked, f.Line, f.Severity))),
            ScannedAt = DateTimeOffset.UtcNow
        };

        _db.PiiScans.Add(entity);
        await _db.SaveChangesAsync(ct);
        _cache.Remove(CacheKeys.Dashboard(userId));

        var high = findings.Where(f => f.Severity == PiiSeverity.High).Select(f => f.Type).Distinct().ToList();
        if (high.Count > 0)
        {
            await _alerts.RaiseAsync(userId, AlertSeverity.High,
                $"Sensitive data found in pasted text: {string.Join(", ", high)}. Remove or rotate these secrets before sharing.",
                ScanSourceType.PiiScan, entity.Id, ct);
        }

        return ToDto(entity);
    }

    public async Task<PagedResult<PiiScanListItemDto>> ListAsync(Guid userId, int page, int pageSize, CancellationToken ct = default)
    {
        (page, pageSize) = Paging.Normalize(page, pageSize);
        var query = _db.PiiScans.AsNoTracking().Where(p => p.UserId == userId);
        var total = await query.CountAsync(ct);
        var items = await query
            .OrderByDescending(p => p.ScannedAt).ThenByDescending(p => p.Id)
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .Select(p => new PiiScanListItemDto(p.Id, p.SourceLabel, p.FindingCount, p.RiskLevel, p.ScannedAt))
            .ToListAsync(ct);

        return new PagedResult<PiiScanListItemDto>(items, page, pageSize, total);
    }

    public async Task<PiiScanDto?> GetAsync(Guid userId, Guid id, CancellationToken ct = default)
    {
        var entity = await _db.PiiScans.AsNoTracking().FirstOrDefaultAsync(p => p.UserId == userId && p.Id == id, ct);
        return entity is null ? null : ToDto(entity);
    }

    public async Task<bool> DeleteAsync(Guid userId, Guid id, CancellationToken ct = default)
    {
        var entity = await _db.PiiScans.FirstOrDefaultAsync(p => p.UserId == userId && p.Id == id, ct);
        if (entity is null) return false;

        _db.PiiScans.Remove(entity);
        await _db.SaveChangesAsync(ct);
        _cache.Remove(CacheKeys.Dashboard(userId));
        return true;
    }

    public static IReadOnlyList<PiiFindingDto> ReadFindings(string json)
    {
        try
        {
            return JsonSerializer.Deserialize<List<PiiFindingDto>>(json) ?? new List<PiiFindingDto>();
        }
        catch (JsonException)
        {
            return Array.Empty<PiiFindingDto>();
        }
    }

    private static PiiScanDto ToDto(PiiScan p) =>
        new(p.Id, p.SourceLabel, p.FindingCount, p.RiskLevel, p.CharacterCount, ReadFindings(p.MaskedFindingsJson), p.ScannedAt);
}
