using CyberGuard.Application.Abstractions;
using CyberGuard.Application.Common;
using CyberGuard.Domain.Entities;
using CyberGuard.Domain.Enums;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Memory;

namespace CyberGuard.Application.Features.Alerts;

public record AlertDto(
    Guid Id, AlertSeverity Severity, string Message, AlertStatus Status,
    ScanSourceType? SourceType, Guid? SourceId, DateTimeOffset CreatedAt);

public record AlertSummaryDto(int New, int Read, int Reviewed, int OpenHigh, int OpenMedium);

public interface IAlertService
{
    /// <summary>Called by the scan services when a result is risky, and for system notices (UC-09).</summary>
    Task RaiseAsync(Guid userId, AlertSeverity severity, string message, ScanSourceType? sourceType, Guid? sourceId, CancellationToken ct = default);

    Task<IReadOnlyList<AlertDto>> ListAsync(Guid userId, AlertStatus? status, AlertSeverity? severity, CancellationToken ct = default);
    Task<AlertSummaryDto> SummaryAsync(Guid userId, CancellationToken ct = default);
    Task<bool> SetStatusAsync(Guid userId, Guid id, AlertStatus status, CancellationToken ct = default);
    Task<int> MarkAllReadAsync(Guid userId, CancellationToken ct = default);
    Task<bool> DeleteAsync(Guid userId, Guid id, CancellationToken ct = default);
    Task<int> CountOpenAsync(Guid userId, CancellationToken ct = default);
}

/// <summary>Alerts CRUD and the New -> Read -> Reviewed lifecycle (Section 7.4, US-23, US-24).</summary>
public class AlertService : IAlertService
{
    private readonly IApplicationDbContext _db;
    private readonly IMemoryCache _cache;

    public AlertService(IApplicationDbContext db, IMemoryCache cache)
    {
        _db = db;
        _cache = cache;
    }

    public async Task RaiseAsync(Guid userId, AlertSeverity severity, string message, ScanSourceType? sourceType, Guid? sourceId, CancellationToken ct = default)
    {
        _db.Alerts.Add(new Alert
        {
            Id = Guid.NewGuid(),
            UserId = userId,
            Severity = severity,
            Message = message.Length > 500 ? message[..500] : message,
            SourceType = sourceType,
            SourceId = sourceId,
            Status = AlertStatus.New,
            CreatedAt = DateTimeOffset.UtcNow
        });

        await _db.SaveChangesAsync(ct);
        _cache.Remove(CacheKeys.Dashboard(userId));
    }

    public async Task<IReadOnlyList<AlertDto>> ListAsync(Guid userId, AlertStatus? status, AlertSeverity? severity, CancellationToken ct = default)
    {
        var query = _db.Alerts.AsNoTracking().Where(a => a.UserId == userId);
        if (status is not null) query = query.Where(a => a.Status == status);
        if (severity is not null) query = query.Where(a => a.Severity == severity);

        return await query.OrderByDescending(a => a.CreatedAt)
            .Take(200)
            .Select(a => new AlertDto(a.Id, a.Severity, a.Message, a.Status, a.SourceType, a.SourceId, a.CreatedAt))
            .ToListAsync(ct);
    }

    public async Task<AlertSummaryDto> SummaryAsync(Guid userId, CancellationToken ct = default)
    {
        var rows = await _db.Alerts.AsNoTracking().Where(a => a.UserId == userId)
            .GroupBy(a => new { a.Status, a.Severity })
            .Select(g => new { g.Key.Status, g.Key.Severity, Count = g.Count() })
            .ToListAsync(ct);

        return new AlertSummaryDto(
            rows.Where(r => r.Status == AlertStatus.New).Sum(r => r.Count),
            rows.Where(r => r.Status == AlertStatus.Read).Sum(r => r.Count),
            rows.Where(r => r.Status == AlertStatus.Reviewed).Sum(r => r.Count),
            rows.Where(r => r.Status != AlertStatus.Reviewed && r.Severity == AlertSeverity.High).Sum(r => r.Count),
            rows.Where(r => r.Status != AlertStatus.Reviewed && r.Severity == AlertSeverity.Medium).Sum(r => r.Count));
    }

    public async Task<bool> SetStatusAsync(Guid userId, Guid id, AlertStatus status, CancellationToken ct = default)
    {
        var entity = await _db.Alerts.FirstOrDefaultAsync(a => a.UserId == userId && a.Id == id, ct);
        if (entity is null) return false;

        switch (status)
        {
            case AlertStatus.Reviewed:
                entity.MarkReviewed();
                break;
            case AlertStatus.Read:
                entity.MarkRead();
                break;
            default:
                throw new ValidationException("status", "An alert can only move forward to Read or Reviewed.");
        }

        await _db.SaveChangesAsync(ct);
        _cache.Remove(CacheKeys.Dashboard(userId));
        return true;
    }

    public async Task<int> MarkAllReadAsync(Guid userId, CancellationToken ct = default)
    {
        var news = await _db.Alerts.Where(a => a.UserId == userId && a.Status == AlertStatus.New).ToListAsync(ct);
        foreach (var a in news) a.MarkRead();
        await _db.SaveChangesAsync(ct);
        _cache.Remove(CacheKeys.Dashboard(userId));
        return news.Count;
    }

    public async Task<bool> DeleteAsync(Guid userId, Guid id, CancellationToken ct = default)
    {
        var entity = await _db.Alerts.FirstOrDefaultAsync(a => a.UserId == userId && a.Id == id, ct);
        if (entity is null) return false;

        _db.Alerts.Remove(entity);
        await _db.SaveChangesAsync(ct);
        _cache.Remove(CacheKeys.Dashboard(userId));
        return true;
    }

    public async Task<int> CountOpenAsync(Guid userId, CancellationToken ct = default) =>
        await _db.Alerts.AsNoTracking().CountAsync(a => a.UserId == userId && a.Status != AlertStatus.Reviewed, ct);
}
